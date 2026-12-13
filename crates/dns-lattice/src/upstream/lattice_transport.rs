//! Adapts the shared transport provider directly to the DNS stream pool.

use std::{sync::Arc, time::Duration};

use async_lattice::runtime::timer::{Clock, TimeoutResult, timeout_at};
use dns_lattice_core::{Error, Result};
use transport_lattice::platform::{TcpConnection, TcpConnector};

use super::{SplitStreamProvider, TcpBackendConfig};

mod datagram;
pub use datagram::TransportDatagramProvider;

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

    async fn open(&self) -> Result<(Self::Reader, Self::Writer)> {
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
        Ok(connection.split())
    }
}

#[cfg(all(test, feature = "native-transport", target_os = "linux"))]
mod tests;
