//! Adapts the shared transport provider directly to the DNS stream pool.

use std::{sync::Arc, time::Duration};

use async_lattice::runtime::timer::{Clock, TimeoutResult, timeout_at};
use dns_lattice_core::{Error, Result};
use transport_lattice::platform::{TcpConnection, TcpConnector, UdpConnect};

use super::{
    DatagramBackend, DirectStreamDriver, OpenedStream, PipelinedStreamBackend, PoolConfig,
    SplitStreamProvider, StreamRuntime, TcpBackendConfig, UdpBackendConfig,
};

mod datagram;
pub use datagram::TransportDatagramProvider;

impl DatagramBackend {
    /// Builds a UDP DNS backend with pooled TCP fallback to the same endpoint.
    ///
    /// The caller owns the transport and runtime. Both phases share the UDP
    /// configuration's total time budget; the fallback uses its own bounded
    /// pool. The UDP bind address applies only to UDP. No socket is opened
    /// or task spawned until a query arrives.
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
        let server = config.server;
        let timeout = config.timeout;
        let fallback = PipelinedStreamBackend::new(
            pool,
            TransportTcpProvider::new(
                provider.clone(),
                Arc::clone(&runtime),
                TcpBackendConfig {
                    server,
                    connect_timeout: timeout,
                    read_timeout: timeout,
                },
            ),
            timeout,
            timeout,
            "tcp",
            &server.to_string(),
            Arc::clone(&runtime),
        )?;
        Ok(Self::new(
            config,
            Arc::new(TransportDatagramProvider::new(provider, runtime)),
            Arc::new(fallback),
        ))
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
}

impl<P: TcpConnector + 'static, C: Clock + 'static> SplitStreamProvider
    for TransportTcpProvider<P, C>
{
    type Reader = <P::Connection as TcpConnection>::Reader;
    type Writer = <P::Connection as TcpConnection>::Writer;

    type Driver = DirectStreamDriver;

    async fn open(&self) -> Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let deadline = self
            .clock
            .now()
            .checked_add(self.config.connect_timeout)
            .ok_or_else(|| Error::Transport("TCP connect deadline exceeds clock range".into()))?;
        // Do not invoke the connector at all for an expired budget.
        if self.config.connect_timeout == Duration::ZERO || self.clock.now() >= deadline {
            return Err(Error::Timeout);
        }
        let connection = match timeout_at(self.clock.as_ref(), deadline, async {
            self.provider.connect(self.config.server).await
        })
        .await
        {
            TimeoutResult::Value(result) => {
                result.map_err(|error| Error::Transport(error.to_string()))?
            }
            TimeoutResult::Elapsed => return Err(Error::Timeout),
        };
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
