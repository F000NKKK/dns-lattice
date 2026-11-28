//! Runtime-independent one-shot DNS over a caller-provided byte stream.

use super::{
    IdCheck, TcpBackendConfig, UpstreamBackend, decode_upstream_response, validate_response,
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// An ordered, exclusively owned stream for one DNS request.
///
/// Implementations must respect the timeout of each operation and drop or
/// close a connection after an incomplete operation; a cancelled request is
/// never reused by this backend.
#[async_trait]
pub trait ByteStream: Send {
    /// Writes every byte or returns an error within the timeout.
    async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()>;
    /// Reads exactly `buffer.len()` bytes or returns an error within the timeout.
    async fn read_exact(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<()>;
}

/// Creates byte streams using the application's network and timer driver.
#[async_trait]
pub trait StreamProvider: Send + Sync {
    /// Connects to `server` within `timeout`.
    async fn connect(&self, server: SocketAddr, timeout: Duration) -> Result<Box<dyn ByteStream>>;
}

/// DNS stream backend with caller-provided I/O and no executor dependency.
///
/// A separate connection is opened per request. This initial implementation
/// does not pool or pipeline connections; it can also serve as a stream
/// fallback for [`super::DatagramBackend`].
pub struct StreamBackend {
    config: TcpBackendConfig,
    provider: Arc<dyn StreamProvider>,
}

impl StreamBackend {
    /// Creates a stream backend using the supplied connector.
    pub fn new(config: TcpBackendConfig, provider: Arc<dyn StreamProvider>) -> Self {
        Self { config, provider }
    }
}

#[async_trait]
impl UpstreamBackend for StreamBackend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let payload = query.encode()?;
        let length = u16::try_from(payload.len()).map_err(|_| Error::MessageTooLong)?;
        let mut frame = Vec::with_capacity(payload.len() + 2);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&payload);
        let mut stream = self
            .provider
            .connect(self.config.server, self.config.connect_timeout)
            .await?;
        stream.write_all(&frame, self.config.read_timeout).await?;
        let mut length_bytes = [0; 2];
        stream
            .read_exact(&mut length_bytes, self.config.read_timeout)
            .await?;
        let mut response = vec![0; usize::from(u16::from_be_bytes(length_bytes))];
        stream
            .read_exact(&mut response, self.config.read_timeout)
            .await?;
        let response = decode_upstream_response(&response)?;
        validate_response(query, &response, IdCheck::Match)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
