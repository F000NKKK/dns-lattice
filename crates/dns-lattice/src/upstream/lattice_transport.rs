//! Adapts the shared transport provider directly to the DNS stream pool.

use std::{sync::Arc, time::Duration};

use async_lattice::{
    io::{AsyncWrite, write_all},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use transport_lattice::platform::{TcpConnection, TcpConnector, UdpConnect};

use super::{
    DatagramBackend, DirectStreamDriver, IdCheck, OpenedStream, PipelinedStreamBackend, PoolConfig,
    PoolStats, SplitStreamProvider, StreamRuntime, TcpBackendConfig, UdpBackendConfig,
    UpstreamBackend, decode_upstream_response, encode_frame, framing::Frames,
    validate_stream_response,
};

mod datagram;
pub use datagram::TransportDatagramProvider;

impl DatagramBackend {
    /// Builds a UDP DNS backend with pooled TCP fallback to the same endpoint.
    ///
    /// The caller owns the transport and runtime. Both phases share the UDP
    /// configuration's total time budget. Passing a disabled pool makes
    /// each TCP fallback use a fresh connection. The bind address applies
    /// only to UDP. No socket or task is created until a query arrives.
    pub fn with_transport<P, R>(
        config: UdpBackendConfig,
        pool: PoolConfig,
        provider: P,
        runtime: Arc<R>,
    ) -> Result<Self>
    where
        P: TcpConnector + UdpConnect + Clone + 'static,
        P::Socket: 'static,
        R: StreamRuntime,
    {
        let timeout = config.timeout;
        let fallback = TransportTcpBackend::with_call_budget(
            TcpBackendConfig {
                server: config.server,
                connect_timeout: timeout,
                read_timeout: timeout,
            },
            pool,
            provider.clone(),
            Arc::clone(&runtime),
            timeout,
        )?;
        Ok(Self::new(
            config,
            Arc::new(TransportDatagramProvider::new(provider, runtime)),
            Arc::new(fallback),
        ))
    }
}

/// DNS-over-TCP on the caller's Transport Lattice provider and Async Lattice
/// runtime. An enabled pool pipelines queries; a disabled pool opens a fresh
/// connection for every exchange without spawning maintenance or I/O tasks.
pub struct TransportTcpBackend<P: TcpConnector + 'static, R: StreamRuntime> {
    mode: TcpMode<P, R>,
}

enum TcpMode<P: TcpConnector + 'static, R: StreamRuntime> {
    Pooled(Box<PipelinedStreamBackend<TransportTcpProvider<P, R>, R>>),
    OneShot {
        opener: TransportTcpProvider<P, R>,
        call_budget: Duration,
    },
}

impl<P: TcpConnector + 'static, R: StreamRuntime> TransportTcpBackend<P, R> {
    /// Configures the backend without opening any sockets or starting tasks.
    /// Use [`PoolConfig::disabled`] to prohibit connection reuse.
    pub fn new(
        config: TcpBackendConfig,
        pool: PoolConfig,
        provider: P,
        runtime: Arc<R>,
    ) -> Result<Self> {
        let call_budget = config
            .connect_timeout
            .saturating_add(config.read_timeout.saturating_mul(2));
        Self::with_call_budget(config, pool, provider, runtime, call_budget)
    }

    fn with_call_budget(
        config: TcpBackendConfig,
        pool: PoolConfig,
        provider: P,
        runtime: Arc<R>,
        call_budget: Duration,
    ) -> Result<Self> {
        let address = config.server;
        let read_timeout = config.read_timeout;
        let opener = TransportTcpProvider::new(provider, Arc::clone(&runtime), config);
        let mode = if pool.is_enabled() {
            TcpMode::Pooled(Box::new(PipelinedStreamBackend::new(
                pool,
                opener,
                read_timeout,
                call_budget,
                "tcp",
                &address.to_string(),
                runtime,
            )?))
        } else {
            TcpMode::OneShot {
                opener,
                call_budget,
            }
        };
        Ok(Self { mode })
    }

    /// Returns the pool counters; all counters are zero without pooling.
    #[must_use]
    pub fn pool_stats(&self) -> PoolStats {
        match &self.mode {
            TcpMode::Pooled(pool) => pool.stats(),
            TcpMode::OneShot { .. } => PoolStats::default(),
        }
    }
}

#[async_trait]
impl<P: TcpConnector + 'static, R: StreamRuntime> UpstreamBackend for TransportTcpBackend<P, R> {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        match &self.mode {
            TcpMode::Pooled(pool) => pool.query(query).await,
            TcpMode::OneShot {
                opener,
                call_budget,
            } => {
                let read_timeout = opener.config.read_timeout;
                if read_timeout.is_zero() || opener.config.connect_timeout.is_zero() {
                    return Err(Error::Timeout);
                }
                let clock = opener.clock.as_ref();
                let deadline = clock.now().checked_add(*call_budget).ok_or_else(|| {
                    Error::Transport("TCP query deadline exceeds clock range".into())
                })?;
                let frame = encode_frame(query)?;
                let connection = match timeout_at(clock, deadline, opener.connect()).await {
                    TimeoutResult::Value(result) => result?,
                    TimeoutResult::Elapsed => return Err(Error::Timeout),
                };
                let (mut reader, mut writer) = connection.split();
                let exchange_deadline = clock
                    .now()
                    .checked_add(read_timeout)
                    .map_or(deadline, |end| end.min(deadline));
                match timeout_at(clock, exchange_deadline, async {
                    write_all(&mut writer, &frame)
                        .await
                        .map_err(|error| Error::Transport(error.to_string()))?;
                    writer
                        .flush()
                        .await
                        .map_err(|error| Error::Transport(error.to_string()))?;
                    let mut frames = Frames::default();
                    let answer = decode_upstream_response(frames.next(&mut reader).await?)?;
                    validate_stream_response(query, &answer, IdCheck::Match)?;
                    Ok(answer)
                })
                .await
                {
                    TimeoutResult::Value(result) => result,
                    TimeoutResult::Elapsed => Err(Error::Timeout),
                }
            }
        }
    }
}

/// Runtime-independent DNS TCP opener using the canonical Transport Lattice
/// provider. Connection establishment has a single absolute deadline; DNS
/// framing and pooling remain the responsibility of the DNS backend.
pub struct TransportTcpProvider<P, C> {
    provider: P,
    clock: Arc<C>,
    config: TcpBackendConfig,
}

impl<P: TcpConnector, C: Clock> TransportTcpProvider<P, C> {
    /// Uses an injected connector and clock. No socket is opened here.
    pub fn new(provider: P, clock: Arc<C>, config: TcpBackendConfig) -> Self {
        Self {
            provider,
            clock,
            config,
        }
    }

    async fn connect(&self) -> Result<P::Connection> {
        let deadline = self
            .clock
            .now()
            .checked_add(self.config.connect_timeout)
            .ok_or_else(|| Error::Transport("TCP connect deadline exceeds clock range".into()))?;
        // Do not invoke the connector at all for an expired budget.
        if self.config.connect_timeout == Duration::ZERO || self.clock.now() >= deadline {
            return Err(Error::Timeout);
        }
        match timeout_at(self.clock.as_ref(), deadline, async {
            self.provider.connect(self.config.server).await
        })
        .await
        {
            TimeoutResult::Value(result) => {
                result.map_err(|error| Error::Transport(error.to_string()))
            }
            TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }
}

impl<P: TcpConnector + 'static, C: Clock + 'static> SplitStreamProvider
    for TransportTcpProvider<P, C>
{
    type Reader = <P::Connection as TcpConnection>::Reader;
    type Writer = <P::Connection as TcpConnection>::Writer;

    type Driver = DirectStreamDriver;

    async fn open(&self) -> Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let connection = self.connect().await?;
        let (reader, writer) = connection.split();
        Ok(OpenedStream::direct(reader, writer))
    }
}

#[cfg(all(
    test,
    feature = "native-transport",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
mod tests;
