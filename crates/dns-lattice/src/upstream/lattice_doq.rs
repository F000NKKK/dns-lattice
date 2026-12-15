//! DNS-over-QUIC over the shared QUIC endpoint contract (RFC 9250).

use std::{io, net::SocketAddr, time::Duration};

use async_lattice::{
    io::write_all,
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, RecordType};
use quic_lattice::{
    model::{ApplicationErrorCode, Direction, EndpointRole},
    platform::{ClientEndpoint, Connection, ReceiveStream, SendStream},
};

use super::{IdCheck, UpstreamBackend, validate_stream_response};

const NO_ERROR: ApplicationErrorCode = ApplicationErrorCode::new(0).unwrap();
const INTERNAL_ERROR: ApplicationErrorCode = ApplicationErrorCode::new(1).unwrap();
const PROTOCOL_ERROR: ApplicationErrorCode = ApplicationErrorCode::new(2).unwrap();
const REQUEST_CANCELLED: ApplicationErrorCode = ApplicationErrorCode::new(3).unwrap();
const DNS_HEADER: usize = 12;
const TCP_KEEPALIVE: u16 = 11;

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
        if query
            .questions
            .iter()
            .any(|q| matches!(q.qtype, RecordType::Other(251 | 252)))
        {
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

            let mut answer = match receive_answer(&mut receive, &mut frame, query).await {
                Ok(answer) => answer,
                Err((code, error)) => {
                    active.code = code;
                    return Err(error);
                }
            };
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

async fn receive_answer(
    stream: &mut impl ReceiveStream,
    frame: &mut Vec<u8>,
    query: &Message,
) -> std::result::Result<Message, (ApplicationErrorCode, Error)> {
    let bad = |message: &str| (PROTOCOL_ERROR, Error::Transport(message.into()));
    let mut end = None;
    loop {
        // Once the length is known, reserve enough for the payload and one
        // byte to distinguish a clean FIN from a second message.
        let wanted = end.map_or(2, |end: usize| end + 1);
        if frame.capacity() < wanted {
            frame.reserve_exact(wanted - frame.len());
        }
        let before = frame.len();
        let spare = frame.capacity() - before;
        let n = stream
            .read_append(frame)
            .await
            .map_err(|e| (REQUEST_CANCELLED, io_error(e)))?;
        if n > spare || before.checked_add(n) != Some(frame.len()) {
            return Err((
                INTERNAL_ERROR,
                Error::Transport("DoQ endpoint violated read contract".into()),
            ));
        }
        if n == 0 {
            break;
        }
        if end.is_none()
            && let Some(prefix) = frame.first_chunk::<2>()
        {
            let length = usize::from(u16::from_be_bytes(*prefix));
            if length < DNS_HEADER {
                return Err(bad("DoQ DNS message shorter than its header"));
            }
            end = Some(2 + length);
        }
        if end.is_some_and(|end| frame.len() > end) {
            return Err(bad("DoQ stream contains bytes after its DNS message"));
        }
    }
    if end != Some(frame.len()) {
        return Err(bad("DoQ stream ended before a complete DNS message"));
    }

    let payload = &frame[2..];
    if payload[..2] != [0, 0] {
        return Err(bad("DoQ response ID is not zero"));
    }
    let answer = Message::decode_exact(payload).map_err(|error| {
        (
            PROTOCOL_ERROR,
            Error::Transport(format!("invalid DoQ response: {error}")),
        )
    })?;
    reject_keepalive(&answer).map_err(|error| (PROTOCOL_ERROR, error))?;
    validate_stream_response(query, &answer, IdCheck::Ignore)
        .map_err(|error| (PROTOCOL_ERROR, error))?;
    Ok(answer)
}

fn reject_keepalive(message: &Message) -> Result<()> {
    if message
        .has_edns_option(TCP_KEEPALIVE)
        .map_err(|error| Error::Transport(format!("invalid DoQ EDNS options: {error}")))?
    {
        return Err(Error::Transport(
            "EDNS TCP keepalive is not allowed over DoQ".into(),
        ));
    }
    Ok(())
}

fn io_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else {
        Error::Transport(format!("DoQ I/O: {error}"))
    }
}

#[cfg(test)]
mod tests;
