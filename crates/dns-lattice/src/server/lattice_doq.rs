//! Inbound DoQ exchanges on an authenticated QUIC Lattice connection.

use std::{
    num::NonZeroUsize,
    pin::pin,
    time::{Duration, Instant},
};

use async_lattice::runtime::timer::{Clock, TimeoutError, timeout_at};
use dns_lattice_async::wire::encode_frame_into_with_id;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Rcode;
use futures_util::{
    StreamExt,
    future::{Either, select},
    stream::FuturesUnordered,
};
use quic_lattice::{
    model::{Direction, EndpointRole},
    platform::{Connection, ReceiveStream, SendStream},
};

use super::{RequestHandler, answer::local_response};
use crate::doq::{
    Active, INTERNAL_ERROR, PROTOCOL_ERROR, REQUEST_CANCELLED, io_error, is_zone_transfer,
    receive_message, reject_keepalive, send_frame,
};

enum ExchangeFailure {
    Stream(Error),
    Connection(Error),
}

impl From<Error> for ExchangeFailure {
    fn from(error: Error) -> Self {
        Self::Stream(error)
    }
}

impl ExchangeFailure {
    fn into_error(self) -> Error {
        match self {
            Self::Stream(error) | Self::Connection(error) => error,
        }
    }
}

fn report_exchange(
    result: std::result::Result<(), ExchangeFailure>,
    report: &mut impl FnMut(Error),
) -> Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(ExchangeFailure::Stream(error)) => {
            report(error);
            Ok(())
        }
        Err(ExchangeFailure::Connection(error)) => Err(error),
    }
}

async fn admit<Q: Connection>(
    connection: &Q,
    deadline: Instant,
) -> Result<Option<Active<Q::Send, Q::Receive>>> {
    Ok(connection
        .accept_bi(deadline)
        .await
        .map_err(io_error)?
        .map(|(send, receive)| Active {
            send: Some(send),
            receive: Some(receive),
            code: REQUEST_CANCELLED,
        }))
}

impl RequestHandler {
    /// Accepts and answers one client-initiated bidirectional DoQ stream.
    ///
    /// The caller supplies a server-side connection authenticated by TLS 1.3
    /// with ALPN `doq`, without early data. The timeout covers acceptance
    /// through reply completion. Returns `Ok(false)` when the connection has
    /// ended, `Ok(true)` after a reply. Success and cancellation do not close
    /// the connection, so another stream may reuse it. Protocol violations
    /// close the connection with `DOQ_PROTOCOL_ERROR`.
    /// Dropping an in-flight call cancels its pending DNS resolution and
    /// releases the stream halves it still owns, not the shared connection.
    ///
    /// The caller controls connection admission, concurrent calls, and
    /// transport-level enforcement against unidirectional streams. No socket,
    /// listener, background task or transfer streaming is created here.
    pub async fn serve_lattice_doq_exchange(
        &self,
        connection: &impl Connection,
        clock: &impl Clock,
        timeout: Duration,
    ) -> Result<bool> {
        let deadline = clock.now().checked_add(timeout).ok_or(Error::Timeout)?;
        if timeout.is_zero() {
            return Err(Error::Timeout);
        }
        match timeout_at(clock, deadline, async {
            let Some(stream) = admit(connection, deadline).await? else {
                return Ok(false);
            };
            self.answer_lattice_doq_stream(connection, clock, deadline, stream)
                .await
                .map_err(ExchangeFailure::into_error)?;
            Ok(true)
        })
        .await
        {
            Ok(result) => result,
            Err(TimeoutError::Elapsed) => Err(Error::Timeout),
        }
    }

    /// Drives one authenticated server-side DoQ connection, with bounded
    /// concurrent exchanges and no spawned tasks. Uses a fresh timeout for
    /// each admission attempt and each admitted exchange.
    ///
    /// The caller must supply a server-side connection authenticated by
    /// TLS 1.3 with ALPN `doq`, without early data. The caller also owns
    /// endpoint admission and enforcement against unidirectional streams.
    ///
    /// Reports stream-local failures without stopping other requests. Orderly
    /// connection end stops admissions and drains accepted streams. An idle
    /// admission timeout drains accepted streams and returns `Error::Timeout`.
    /// Connection errors stop all exchanges. Dropping this future cancels its
    /// streams; the caller retains ownership of the transport connection.
    pub async fn serve_lattice_doq_session(
        &self,
        connection: &impl Connection,
        clock: &impl Clock,
        max_in_flight: NonZeroUsize,
        timeout: Duration,
        mut on_stream_error: impl FnMut(Error) + Send,
    ) -> Result<()> {
        if timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let mut active = FuturesUnordered::new();
        let mut end = None;
        loop {
            if end.is_some() || active.len() == max_in_flight.get() {
                let Some(result) = active.next().await else {
                    return end.expect("only an ended session can have no active exchanges");
                };
                report_exchange(result, &mut on_stream_error)?;
                continue;
            }

            let deadline = clock.now().checked_add(timeout).ok_or(Error::Timeout)?;
            let mut admission = pin!(timeout_at(clock, deadline, admit(connection, deadline)));
            let accepted = loop {
                if active.is_empty() {
                    break admission.await;
                }
                // Drive the same admission future while earlier streams finish.
                // Recreating it could cancel provider work and renew its deadline.
                match select(active.next(), admission.as_mut()).await {
                    Either::Left((completed, _)) => {
                        report_exchange(
                            completed.expect("active set was not empty"),
                            &mut on_stream_error,
                        )?;
                    }
                    Either::Right((accepted, _)) => break accepted,
                }
            };
            let stream = match accepted {
                Ok(Ok(Some(stream))) => stream,
                Ok(Ok(None)) => {
                    end = Some(Ok(()));
                    continue;
                }
                Ok(Err(error)) => return Err(error),
                Err(TimeoutError::Elapsed) => {
                    end = Some(Err(Error::Timeout));
                    continue;
                }
            };
            let deadline = clock.now().checked_add(timeout).ok_or(Error::Timeout)?;
            active.push(async move {
                match timeout_at(
                    clock,
                    deadline,
                    self.answer_lattice_doq_stream(connection, clock, deadline, stream),
                )
                .await
                {
                    Ok(result) => result,
                    Err(TimeoutError::Elapsed) => Err(Error::Timeout.into()),
                }
            });
        }
    }

    // Process an already admitted stream without taking ownership of connection
    // admission. Keep the two halves under one cancellation guard.
    async fn answer_lattice_doq_stream<Q: Connection>(
        &self,
        connection: &Q,
        clock: &impl Clock,
        deadline: Instant,
        mut active: Active<Q::Send, Q::Receive>,
    ) -> std::result::Result<(), ExchangeFailure> {
        // A provider can return the halves in the same poll that runs
        // out the deadline. Cancel them before reading a DNS message.
        if clock.now() >= deadline {
            return Err(Error::Timeout.into());
        }
        let stream = active.send.as_ref().unwrap().id();
        let valid = stream == active.receive.as_ref().unwrap().id()
            && stream.initiator() == EndpointRole::Client
            && stream.direction() == Direction::Bidirectional;
        if !valid {
            active.code = INTERNAL_ERROR;
            let _ = connection.close(INTERNAL_ERROR);
            return Err(ExchangeFailure::Connection(Error::Transport(
                "DoQ endpoint returned invalid stream halves".into(),
            )));
        }

        let mut frame = Vec::new();
        let received = receive_message(
            active.receive.as_mut().unwrap(),
            &mut frame,
            clock,
            deadline,
        )
        .await;
        // Do not close the shared connection from a late receive result.
        if clock.now() >= deadline {
            return Err(Error::Timeout.into());
        }
        let query = match received {
            Ok(query) if !query.header.qr => query,
            Ok(_) => {
                let _ = connection.close(PROTOCOL_ERROR);
                active.code = PROTOCOL_ERROR;
                return Err(ExchangeFailure::Connection(Error::Transport(
                    "DoQ client sent a response".into(),
                )));
            }
            Err((code, error)) => {
                active.code = code;
                if code == PROTOCOL_ERROR || code == INTERNAL_ERROR {
                    let _ = connection.close(code);
                    return Err(ExchangeFailure::Connection(error));
                }
                return Err(error.into());
            }
        };
        drop(active.receive.take());
        if clock.now() >= deadline {
            return Err(Error::Timeout.into());
        }
        let mut answer = if is_zone_transfer(&query) {
            local_response(&query, Rcode::NotImp)
        } else {
            self.answer_message(&query).await
        };
        if answer.header.truncated || reject_keepalive(&answer).is_err() {
            answer = local_response(&query, Rcode::ServFail);
        }
        answer.header.truncated = false;
        frame.clear();
        if encode_frame_into_with_id(&answer, 0, &mut frame).is_err() {
            let mut failure = local_response(&query, Rcode::ServFail);
            failure.header.truncated = false;
            encode_frame_into_with_id(&failure, 0, &mut frame)?;
        }
        if clock.now() >= deadline {
            return Err(Error::Timeout.into());
        }
        send_frame(active.send.as_mut().unwrap(), &frame, clock, deadline)
            .await
            .map_err(io_error)?;
        if clock.now() >= deadline {
            return Err(Error::Timeout.into());
        }
        active
            .send
            .take()
            .unwrap()
            .finish()
            .await
            .map_err(io_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
