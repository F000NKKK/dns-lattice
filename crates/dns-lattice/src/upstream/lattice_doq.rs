//! DNS-over-QUIC over the shared QUIC endpoint contract (RFC 9250).

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use async_lattice::runtime::timer::{Clock, TimeoutError, timeout_at};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use quic_lattice::{
    model::{ApplicationErrorCode, Direction, EndpointRole},
    platform::{ClientEndpoint, Connection, ReceiveStream, SendStream},
};

use crate::doq::{
    Active, INTERNAL_ERROR, NO_ERROR, PROTOCOL_ERROR, REQUEST_CANCELLED, io_error,
    is_zone_transfer, receive_message, reject_keepalive, send_frame,
};

use super::{IdCheck, UpstreamBackend, validate_stream_response};

/// Connection target and total budget for one DoQ exchange.
pub struct LatticeDoqConfig {
    /// Upstream address, typically on port 853.
    pub server: SocketAddr,
    /// Expected authenticated TLS server identity.
    pub server_name: String,
    /// Absolute budget measured from the beginning of each query.
    pub timeout: Duration,
}

/// DoQ upstream for ordinary single-response queries using a caller-supplied QUIC endpoint.
///
/// The endpoint must authenticate the configured server identity, require TLS 1.3
/// with ALPN `doq`, and return only after handshake completion (no early data).
/// This backend opens and closes one connection per query without retries or
/// detached tasks. It does not provide a socket endpoint or zone transfers.
pub struct LatticeDoqBackend<E, C> {
    endpoint: E,
    clock: C,
    config: LatticeDoqConfig,
}

impl<E: ClientEndpoint, C: Clock> LatticeDoqBackend<E, C> {
    /// Binds the upstream to a preconfigured DoQ endpoint and its monotonic clock.
    pub fn new(endpoint: E, clock: C, config: LatticeDoqConfig) -> Self {
        Self {
            endpoint,
            clock,
            config,
        }
    }
}

/// Resolver backend that opens one DoQ stream per query on a supplied connection.
///
/// Supply a client-side TLS 1.3 connection authenticated for the upstream
/// with ALPN `doq`, without early data. The provider owns transport progress;
/// this adapter does not connect, pool, retry, or spawn a task. Independent
/// requests use separate streams and a timeout does not close the connection.
/// After a connection failure, the application must replace its backend.
pub struct LatticeDoqOnConnection<Q, C> {
    connection: Q,
    clock: C,
    timeout: Duration,
}

impl<Q: Connection, C: Clock> LatticeDoqOnConnection<Q, C> {
    /// Binds an authenticated connection and a fresh absolute timeout per query.
    pub fn new(connection: Q, clock: C, timeout: Duration) -> Self {
        Self {
            connection,
            clock,
            timeout,
        }
    }
}

#[async_trait]
impl<Q: Connection, C: Clock> UpstreamBackend for LatticeDoqOnConnection<Q, C> {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        resolve_lattice_doq_on_connection(&self.connection, &self.clock, self.timeout, query).await
    }
}

struct Closing<C: Connection> {
    connection: C,
    code: ApplicationErrorCode,
}

impl<C: Connection> Drop for Closing<C> {
    fn drop(&mut self) {
        let _ = self.connection.close(self.code);
    }
}

#[async_trait]
impl<E: ClientEndpoint, C: Clock> UpstreamBackend for LatticeDoqBackend<E, C> {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let deadline = self
            .clock
            .now()
            .checked_add(self.config.timeout)
            .ok_or(Error::Timeout)?;
        if self.config.timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let frame = encode_query(query)?;

        let result = timeout_at(&self.clock, deadline, async {
            let connection = self
                .endpoint
                .connect(self.config.server, &self.config.server_name, deadline)
                .await
                .map_err(io_error)?;
            let mut active = Closing {
                connection,
                code: REQUEST_CANCELLED,
            };
            match exchange(&active.connection, &self.clock, deadline, query, frame).await {
                Ok(answer) => {
                    active.code = NO_ERROR;
                    Ok(answer)
                }
                Err((code, error)) => {
                    active.code = code;
                    Err(error)
                }
            }
        })
        .await;

        match result {
            Ok(result) => result,
            Err(TimeoutError::Elapsed) => Err(Error::Timeout),
        }
    }
}

/// Resolves one query on an already authenticated DoQ connection.
///
/// The caller owns a client-side TLS 1.3 connection negotiated with ALPN
/// `doq`, without early data. The timeout covers one independently opened
/// bidirectional stream. Success, a stream I/O failure, cancellation or a
/// timeout do not close the connection; a DoQ protocol failure closes it.
/// No connection pool, automatic retry or detached task is created.
pub async fn resolve_lattice_doq_on_connection(
    connection: &impl Connection,
    clock: &impl Clock,
    timeout: Duration,
    query: &Message,
) -> Result<Message> {
    let deadline = clock.now().checked_add(timeout).ok_or(Error::Timeout)?;
    if timeout.is_zero() {
        return Err(Error::Timeout);
    }
    let frame = encode_query(query)?;
    match timeout_at(
        clock,
        deadline,
        exchange(connection, clock, deadline, query, frame),
    )
    .await
    {
        Err(TimeoutError::Elapsed) => Err(Error::Timeout),
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err((code, error))) => {
            if code == PROTOCOL_ERROR || code == INTERNAL_ERROR {
                let _ = connection.close(code);
            }
            Err(error)
        }
    }
}

fn encode_query(query: &Message) -> Result<Vec<u8>> {
    if is_zone_transfer(query) {
        return Err(Error::Transport(
            "DoQ backend does not support zone transfers".into(),
        ));
    }
    reject_keepalive(query)?;
    dns_lattice_async::wire::encode_frame_with_id(query, 0)
}

async fn exchange(
    connection: &impl Connection,
    clock: &impl Clock,
    deadline: Instant,
    query: &Message,
    mut frame: Vec<u8>,
) -> std::result::Result<Message, (ApplicationErrorCode, Error)> {
    let local_io = |error| (REQUEST_CANCELLED, io_error(error));
    // A one-shot connection can finish authentication on the deadline.
    // The outer timer cannot prevent more I/O in that same poll.
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    let (send, receive) = connection.open_bi(deadline).await.map_err(local_io)?;
    let mut active = Active {
        send: Some(send),
        receive: Some(receive),
        code: REQUEST_CANCELLED,
    };
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    let id = active.send.as_ref().unwrap().id();
    let valid = id == active.receive.as_ref().unwrap().id()
        && id.initiator() == EndpointRole::Client
        && id.direction() == Direction::Bidirectional;
    if !valid {
        active.code = INTERNAL_ERROR;
        return Err((
            INTERNAL_ERROR,
            Error::Transport("DoQ endpoint returned invalid stream halves".into()),
        ));
    }
    send_frame(active.send.as_mut().unwrap(), &frame, clock, deadline)
        .await
        .map_err(local_io)?;
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    active
        .send
        .take()
        .unwrap()
        .finish()
        .await
        .map_err(local_io)?;
    // The provider may finish within the poll that exhausts this budget.
    // The timer rejects the result, but cannot undo response I/O in this poll.
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    frame.clear();
    let received = receive_message(
        active.receive.as_mut().unwrap(),
        &mut frame,
        clock,
        deadline,
    )
    .await;
    // An I/O result observed on the deadline is a local cancellation. Do
    // not apply protocol disposition to the shared connection from it.
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    let mut answer = match received {
        Ok(answer) => answer,
        Err((code, error)) => {
            active.code = code;
            return Err((code, error));
        }
    };
    drop(active.receive.take());
    validate_stream_response(query, &answer, IdCheck::Ignore)
        .map_err(|error| (PROTOCOL_ERROR, error))?;
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    answer.header.id = query.header.id;
    Ok(answer)
}

#[cfg(test)]
mod tests;
