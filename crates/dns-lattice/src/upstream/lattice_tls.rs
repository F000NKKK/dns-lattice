//! DNS-over-TLS using a caller-selected TLS engine and transport connector.

use std::{
    io,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

use async_lattice::runtime::{
    semaphore::Semaphore,
    timer::{Clock, TimeoutResult, timeout_at},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use tls_lattice::platform::{ClientHandshake, DuplexTlsSession};
use transport_lattice::platform::{TcpConnection, TcpConnector};

use super::{
    IdCheck, OpenedStream, SplitStreamProvider, TcpBackendConfig, UpstreamBackend,
    byte_stream::pool::{Connection, IdlePool},
    decode_upstream_response,
    framing::{Frames, write_frame},
    validate_stream_response,
};

type Reader<P> = <<P as TcpConnector>::Connection as TcpConnection>::Reader;
type Writer<P> = <<P as TcpConnector>::Connection as TcpConnection>::Writer;

/// DNS-over-TLS client over canonical transport and secure-session contracts.
///
/// Each exchange exclusively owns its TLS session. The connect budget covers
/// TCP and authentication together; the read budget covers writing, flushing
/// and reading the response. Cancellation discards the session. Sequential
/// reuse is opt-in; independent pipelining requires a full-duplex driver.
pub struct TransportTlsBackend<P, H, C>
where
    P: TcpConnector,
    H: ClientHandshake<Reader<P>, Writer<P>>,
{
    config: TcpBackendConfig,
    provider: P,
    handshake: H,
    clock: Arc<C>,
    pool: IdlePool<H::Session, Frames>,
    admission: Option<Arc<Semaphore>>,
}

impl<P, H, C> TransportTlsBackend<P, H, C>
where
    P: TcpConnector,
    H: ClientHandshake<Reader<P>, Writer<P>>,
    C: Clock,
{
    /// Creates a DoT backend with explicit transport, TLS policy and clock.
    /// No connection is opened until a query is submitted.
    pub fn new(config: TcpBackendConfig, provider: P, handshake: H, clock: Arc<C>) -> Self {
        Self {
            config,
            provider,
            handshake,
            clock,
            pool: IdlePool::disabled(),
            admission: None,
        }
    }

    /// Enables bounded sequential session reuse. The limit includes both
    /// active and idle sessions; waiting for a permit consumes the original
    /// query deadline. Zero idle timeout or lifetime disables retention,
    /// but the concurrency limit remains active. Failed exchanges are
    /// discarded and never automatically replayed.
    #[must_use]
    pub fn with_sequential_pool(
        mut self,
        limit: NonZeroUsize,
        idle_timeout: Duration,
        max_lifetime: Duration,
    ) -> Self {
        self.pool = IdlePool::new(limit.get(), idle_timeout).with_max_lifetime(max_lifetime);
        self.admission = Some(Semaphore::new(limit.get()));
        self
    }

    /// Drops expired idle sessions using the injected clock.
    /// No implicit maintenance task is created.
    pub fn purge_expired_connections(&self) -> usize {
        self.pool.purge_expired_at(self.clock.now())
    }

    async fn connect(&self, deadline: Instant) -> Result<H::Session> {
        connect_tls(
            &self.provider,
            &self.handshake,
            self.clock.as_ref(),
            self.config.server,
            deadline,
        )
        .await
    }
}

#[async_trait]
impl<P, H, C> UpstreamBackend for TransportTlsBackend<P, H, C>
where
    P: TcpConnector,
    H: ClientHandshake<Reader<P>, Writer<P>>,
    C: Clock,
{
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if self.config.read_timeout.is_zero() || self.config.connect_timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let start = self.clock.now();
        let total_end = start
            .checked_add(self.config.connect_timeout)
            .and_then(|end| end.checked_add(self.config.read_timeout))
            .ok_or_else(|| Error::Transport("TLS query deadline exceeds clock range".into()))?;
        let _permit = if let Some(admission) = &self.admission {
            match timeout_at(self.clock.as_ref(), total_end, admission.acquire()).await {
                TimeoutResult::Value(Ok(permit)) => Some(permit),
                TimeoutResult::Value(Err(_)) => {
                    return Err(Error::Transport("TLS session admission closed".into()));
                }
                TimeoutResult::Elapsed => return Err(Error::Timeout),
            }
        } else {
            None
        };
        // Reject unencodable local messages before touching an idle session
        // or establishing a new connection. Admission still bounds memory
        // for concurrent exchanges, and encoding consumes the total budget.
        let bytes = query.encode();
        if self.clock.now() >= total_end {
            return Err(Error::Timeout);
        }
        let bytes = bytes?;
        let mut connection = match self.pool.take_at(self.clock.now()) {
            Some(connection) => connection,
            None => {
                let connect_end = self
                    .clock
                    .now()
                    .checked_add(self.config.connect_timeout)
                    .ok_or_else(|| {
                        Error::Transport("TLS connect deadline exceeds clock range".into())
                    })?
                    .min(total_end);
                let session = self.connect(connect_end).await?;
                Connection::with_buffer(session, self.clock.now(), Frames::default())
            }
        };
        let exchange_end = self
            .clock
            .now()
            .checked_add(self.config.read_timeout)
            .ok_or_else(|| Error::Transport("TLS exchange deadline exceeds clock range".into()))?
            .min(total_end);
        let result = match timeout_at(self.clock.as_ref(), exchange_end, async {
            write_frame(&mut connection.stream, &bytes).await?;
            let response = decode_upstream_response(
                connection
                    .response_buffer
                    .next(&mut connection.stream)
                    .await?,
            )?;
            validate_stream_response(query, &response, IdCheck::Match)?;
            Ok(response)
        })
        .await
        {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(Error::Timeout),
        };
        if result.is_ok() && connection.response_buffer.prepare_for_idle() {
            self.pool.put_at(connection, self.clock.now());
        }
        result
    }
}

/// Opens explicitly driven TLS sessions for the common pipelined DNS pool.
/// The injected clock bounds TCP connection and authentication together.
/// The pool owns the returned driver task; no detached worker is created.
pub struct TransportPipelinedTlsProvider<P, H, C> {
    config: TcpBackendConfig,
    provider: P,
    handshake: H,
    clock: Arc<C>,
}

impl<P, H, C> TransportPipelinedTlsProvider<P, H, C>
where
    P: TcpConnector,
    H: ClientHandshake<Reader<P>, Writer<P>>,
    H::Session: DuplexTlsSession,
    C: Clock,
{
    /// Creates a provider without opening sockets or starting tasks.
    pub fn new(config: TcpBackendConfig, provider: P, handshake: H, clock: Arc<C>) -> Self {
        Self {
            config,
            provider,
            handshake,
            clock,
        }
    }
}

impl<P, H, C> SplitStreamProvider for TransportPipelinedTlsProvider<P, H, C>
where
    P: TcpConnector + 'static,
    H: ClientHandshake<Reader<P>, Writer<P>> + 'static,
    H::Session: DuplexTlsSession,
    C: Clock + 'static,
{
    type Reader = <H::Session as DuplexTlsSession>::Reader;
    type Writer = <H::Session as DuplexTlsSession>::Writer;
    type Driver = <H::Session as DuplexTlsSession>::Driver;

    async fn open(&self) -> Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let deadline = self
            .clock
            .now()
            .checked_add(self.config.connect_timeout)
            .ok_or_else(|| Error::Transport("TLS connect deadline exceeds clock range".into()))?;
        let session = connect_tls(
            &self.provider,
            &self.handshake,
            self.clock.as_ref(),
            self.config.server,
            deadline,
        )
        .await?;
        let (reader, writer, driver) = session
            .into_duplex()
            .map_err(|error| Error::Tls(error.to_string()))?;
        Ok(OpenedStream {
            reader,
            writer,
            driver: Some(driver),
        })
    }
}

async fn connect_tls<P, H, C>(
    provider: &P,
    handshake: &H,
    clock: &C,
    server: std::net::SocketAddr,
    deadline: Instant,
) -> Result<H::Session>
where
    P: TcpConnector,
    H: ClientHandshake<Reader<P>, Writer<P>>,
    C: Clock,
{
    match timeout_at(clock, deadline, async {
        let connection = provider
            .connect(server)
            .await
            .map_err(|error| Error::Transport(error.to_string()))?;
        let (reader, writer) = connection.split();
        handshake
            .connect(reader, writer)
            .await
            .map_err(map_handshake_error)
    })
    .await
    {
        TimeoutResult::Value(result) => result,
        TimeoutResult::Elapsed => Err(Error::Timeout),
    }
}

// A peer disappearing on the underlying stream is not a TLS policy failure.
// Keep protocol and authentication errors from the TLS provider as TLS errors.
fn map_handshake_error(error: io::Error) -> Error {
    let details = error.to_string();
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => Error::Transport(details),
        _ => Error::Tls(details),
    }
}

#[cfg(all(
    test,
    feature = "native-transport",
    any(feature = "lattice-tls-ring", feature = "lattice-tls-aws-lc"),
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
mod tests;
