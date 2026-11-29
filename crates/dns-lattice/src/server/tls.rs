//! Runtime-independent TLS acceptance over caller-provided futures I/O.

use crate::upstream::{
    AsyncByteStream, ByteStream, async_io_provider::bounded, tls_stream::TlsStream,
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use rustls::ServerConfig;
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// Accepts raw streams for a TLS or other futures-I/O protocol handler.
#[async_trait]
pub trait RawStreamListener: Send + Sync {
    /// Accepts a raw bidirectional stream and its peer address.
    async fn accept_raw(&self) -> Result<(Box<dyn AsyncByteStream>, SocketAddr)>;
}

/// Accepts TLS over a caller-provided stream and TLS server configuration.
///
/// The application accepts and schedules each connection independently so a
/// slow TLS handshake cannot block acceptance of subsequent connections.
/// The returned stream can be passed to [`super::RequestHandler::serve_stream`]
/// to serve DNS-over-TLS. Dropping the handshake future closes the raw stream.
pub struct TlsAcceptor {
    config: Arc<ServerConfig>,
}
impl TlsAcceptor {
    /// Uses the caller's certificate, client authentication policy and provider.
    pub fn new(config: Arc<ServerConfig>) -> Self {
        Self { config }
    }

    /// Performs the TLS handshake within `timeout` and returns a DNS byte stream.
    pub async fn accept(
        &self,
        raw: Box<dyn AsyncByteStream>,
        timeout: Duration,
    ) -> Result<Box<dyn ByteStream>> {
        let acceptor = futures_rustls::TlsAcceptor::from(self.config.clone());
        let stream = bounded(timeout, acceptor.accept(raw))
            .await
            .map_err(|error| match error {
                Error::Transport(message) => Error::Tls(message),
                other => other,
            })?;
        Ok(Box::new(TlsStream(stream)))
    }
}

#[cfg(all(test, any(feature = "tls-ring", feature = "tls-aws-lc")))]
mod tests;
