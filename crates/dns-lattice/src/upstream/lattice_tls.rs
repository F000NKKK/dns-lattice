//! DNS-over-TLS using a caller-selected TLS engine and transport connector.

use std::{sync::Arc, time::Instant};

use async_lattice::runtime::timer::{Clock, TimeoutResult, timeout_at};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use tls_lattice::platform::ClientHandshake;
use transport_lattice::platform::{TcpConnection, TcpConnector};

use super::{
    IdCheck, TcpBackendConfig, UpstreamBackend, decode_upstream_response,
    framing::{Frames, write_frame},
    validate_response,
};

type Reader<P> = <<P as TcpConnector>::Connection as TcpConnection>::Reader;
type Writer<P> = <<P as TcpConnector>::Connection as TcpConnection>::Writer;

/// DNS-over-TLS client over canonical transport and secure-session contracts.
///
/// Each exchange owns its TLS session. The connect budget covers TCP and TLS
/// authentication together; the read budget covers writing, flushing and
/// reading the response. Cancellation discards the session. Connection
/// pooling requires a concurrent TLS session driver and is not enabled here.
pub struct TransportTlsBackend<P, H, C> {
    config: TcpBackendConfig,
    provider: P,
    handshake: H,
    clock: Arc<C>,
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
        }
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
        let connect_end = start
            .checked_add(self.config.connect_timeout)
            .ok_or_else(|| Error::Transport("TLS connect deadline exceeds clock range".into()))?;
        let total_end = connect_end
            .checked_add(self.config.read_timeout)
            .ok_or_else(|| Error::Transport("TLS query deadline exceeds clock range".into()))?;
        let mut session = self.connect(connect_end).await?;
        let exchange_end = self
            .clock
            .now()
            .checked_add(self.config.read_timeout)
            .ok_or_else(|| Error::Transport("TLS exchange deadline exceeds clock range".into()))?
            .min(total_end);
        match timeout_at(self.clock.as_ref(), exchange_end, async {
            let bytes = query.encode()?;
            write_frame(&mut session, &bytes).await?;
            let mut frames = Frames::default();
            let response = decode_upstream_response(frames.next(&mut session).await?)?;
            validate_response(query, &response, IdCheck::Match)?;
            Ok(response)
        })
        .await
        {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }
}

#[cfg(all(
    test,
    feature = "native-transport",
    feature = "lattice-tls-ring",
    target_os = "linux"
))]
mod tests;
