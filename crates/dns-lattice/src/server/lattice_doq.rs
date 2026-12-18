//! Inbound DoQ exchanges on an authenticated QUIC Lattice connection.

use std::time::{Duration, Instant};

use async_lattice::runtime::timer::{Clock, TimeoutError, timeout_at};
use dns_lattice_async::wire::encode_frame_into_with_id;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Rcode;
use quic_lattice::{
    model::{Direction, EndpointRole},
    platform::{Bidirectional, Connection, ReceiveStream, SendStream},
};

use super::{RequestHandler, answer::local_response};
use crate::doq::{
    Active, INTERNAL_ERROR, PROTOCOL_ERROR, REQUEST_CANCELLED, io_error, is_zone_transfer,
    receive_message, reject_keepalive, send_frame,
};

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
            let Some((send, receive)) = connection.accept_bi(deadline).await.map_err(io_error)?
            else {
                return Ok(false);
            };
            self.answer_lattice_doq_stream(connection, clock, deadline, (send, receive))
                .await?;
            Ok(true)
        })
        .await
        {
            Ok(result) => result,
            Err(TimeoutError::Elapsed) => Err(Error::Timeout),
        }
    }

    // Process an already admitted stream without taking ownership of connection
    // admission. Keep the two halves under one cancellation guard.
    async fn answer_lattice_doq_stream<Q: Connection>(
        &self,
        connection: &Q,
        clock: &impl Clock,
        deadline: Instant,
        stream: Bidirectional<Q::Send, Q::Receive>,
    ) -> Result<()> {
        let mut active = Active {
            send: Some(stream.0),
            receive: Some(stream.1),
            code: REQUEST_CANCELLED,
        };
        // A provider can return the halves in the same poll that runs
        // out the deadline. Cancel them before reading a DNS message.
        if clock.now() >= deadline {
            return Err(Error::Timeout);
        }
        let stream = active.send.as_ref().unwrap().id();
        let valid = stream == active.receive.as_ref().unwrap().id()
            && stream.initiator() == EndpointRole::Client
            && stream.direction() == Direction::Bidirectional;
        if !valid {
            active.code = INTERNAL_ERROR;
            let _ = connection.close(INTERNAL_ERROR);
            return Err(Error::Transport(
                "DoQ endpoint returned invalid stream halves".into(),
            ));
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
            return Err(Error::Timeout);
        }
        let query = match received {
            Ok(query) if !query.header.qr => query,
            Ok(_) => {
                let _ = connection.close(PROTOCOL_ERROR);
                active.code = PROTOCOL_ERROR;
                return Err(Error::Transport("DoQ client sent a response".into()));
            }
            Err((code, error)) => {
                if code == PROTOCOL_ERROR || code == INTERNAL_ERROR {
                    let _ = connection.close(code);
                }
                active.code = code;
                return Err(error);
            }
        };
        drop(active.receive.take());
        if clock.now() >= deadline {
            return Err(Error::Timeout);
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
            return Err(Error::Timeout);
        }
        send_frame(active.send.as_mut().unwrap(), &frame, clock, deadline)
            .await
            .map_err(io_error)?;
        if clock.now() >= deadline {
            return Err(Error::Timeout);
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
