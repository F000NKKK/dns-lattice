//! DNS-over-TLS using a caller-selected TLS engine and transport connector.

use std::{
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
use tls_lattice::platform::ClientHandshake;
use transport_lattice::platform::{TcpConnection, TcpConnector};

use super::{
    IdCheck, TcpBackendConfig, UpstreamBackend,
    byte_stream::pool::{Connection, IdlePool},
    decode_upstream_response,
    framing::{Frames, write_frame},
    validate_response,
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
        match timeout_at(self.clock.as_ref(), deadline, async {
            let connection = self
                .provider
                .connect(self.config.server)
                .await
                .map_err(|error| Error::Transport(error.to_string()))?;
            let (reader, writer) = connection.split();
            self.handshake
                .connect(reader, writer)
                .await
                .map_err(|error| Error::Tls(error.to_string()))
        })
        .await
        {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(Error::Timeout),
        }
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
            let bytes = query.encode()?;
            write_frame(&mut connection.stream, &bytes).await?;
            let response = decode_upstream_response(
                connection
                    .response_buffer
                    .next(&mut connection.stream)
                    .await?,
            )?;
            validate_response(query, &response, IdCheck::Match)?;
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

#[cfg(all(
    test,
    feature = "native-transport",
    feature = "lattice-tls-ring",
    target_os = "linux"
))]
mod tests;
