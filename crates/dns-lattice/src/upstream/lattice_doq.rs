//! DNS-over-QUIC over the shared QUIC endpoint contract (RFC 9250).

use std::{net::SocketAddr, time::Duration};

use async_lattice::{
    io::write_all,
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use quic_lattice::{
    model::{ApplicationErrorCode, Direction, EndpointRole},
    platform::{ClientEndpoint, Connection, ReceiveStream, SendStream},
};

use crate::doq::{
    INTERNAL_ERROR, NO_ERROR, PROTOCOL_ERROR, REQUEST_CANCELLED, io_error, is_zone_transfer,
    receive_message, reject_keepalive,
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
        if is_zone_transfer(query) {
            return Err(Error::Transport(
                "DoQ backend does not support zone transfers".into(),
            ));
        }
        reject_keepalive(query)?;
        let mut frame = dns_lattice_async::wire::encode_frame_with_id(query, 0)?;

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
            let (mut send, mut receive) = active
                .connection
                .open_bi(deadline)
                .await
                .map_err(io_error)?;
            let stream = send.id();
            if stream != receive.id()
                || stream.initiator() != EndpointRole::Client
                || stream.direction() != Direction::Bidirectional
            {
                active.code = INTERNAL_ERROR;
                return Err(Error::Transport(
                    "DoQ endpoint returned invalid stream halves".into(),
                ));
            }

            write_all(&mut send, &frame).await.map_err(io_error)?;
            send.finish().await.map_err(io_error)?;
            frame.clear();

            let mut answer = match receive_message(&mut receive, &mut frame).await {
                Ok(answer) => answer,
                Err((code, error)) => {
                    active.code = code;
                    return Err(error);
                }
            };
            if let Err(error) = validate_stream_response(query, &answer, IdCheck::Ignore) {
                active.code = PROTOCOL_ERROR;
                return Err(error);
            }
            if self.clock.now() >= deadline {
                return Err(Error::Timeout);
            }
            answer.header.id = query.header.id;
            active.code = NO_ERROR;
            Ok(answer)
        })
        .await;

        match result {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }
}

#[cfg(test)]
mod tests;
