//! Runtime-independent TLS stream provider using futures-rustls.

use super::{
    AsyncIoProvider, ByteStream, StreamProvider,
    async_io_provider::{AsyncIoClock, bounded},
};
use async_lattice::runtime::timer::{TimeoutResult, timeout_at};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use futures_lite::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::{
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

/// A runtime-independent, bidirectional futures I/O stream.
pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncByteStream for T {}

/// Opens raw bidirectional streams for TLS using an application I/O driver.
#[async_trait]
pub trait RawStreamProvider: Send + Sync {
    /// Opens a stream to `server` within `timeout`.
    async fn connect(
        &self,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<Box<dyn AsyncByteStream>>;
}

#[async_trait]
impl RawStreamProvider for AsyncIoProvider {
    async fn connect(
        &self,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<Box<dyn AsyncByteStream>> {
        Ok(Box::new(
            bounded(timeout, async_io::Async::<TcpStream>::connect(server)).await?,
        ))
    }
}

/// TLS connector for [`super::StreamBackend`], independent of the executor.
///
/// The supplied `ClientConfig` controls certificate verification, trust
/// roots and the cryptographic provider. DNS-over-TLS uses this with a
/// `StreamBackend` and an appropriate server name and socket address. The
/// stream connection timeout covers both raw connect and TLS handshake.
///
/// ```
/// use std::{sync::Arc, time::Duration};
/// use dns_lattice::upstream::{AsyncIoProvider, StreamBackend, TcpBackendConfig, TlsStreamProvider};
/// use rustls::ClientConfig;
/// use rustls_pki_types::ServerName;
/// fn backend(config: Arc<ClientConfig>, name: ServerName<'static>) -> StreamBackend {
///     let tls = TlsStreamProvider::new(Arc::new(AsyncIoProvider), config, name);
///     StreamBackend::new(TcpBackendConfig {
///         server: "127.0.0.1:853".parse().unwrap(),
///         connect_timeout: Duration::from_secs(3), read_timeout: Duration::from_secs(3),
///     }, Arc::new(tls))
/// }
/// ```
pub struct TlsStreamProvider {
    raw: Arc<dyn RawStreamProvider>,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}
impl TlsStreamProvider {
    /// Creates a TLS provider using the caller's raw stream and TLS policy.
    pub fn new(
        raw: Arc<dyn RawStreamProvider>,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Self {
        Self {
            raw,
            config,
            server_name,
        }
    }
}

type ClientStream = futures_rustls::client::TlsStream<Box<dyn AsyncByteStream>>;

impl TlsStreamProvider {
    async fn open_tls(&self, server: SocketAddr, timeout: Duration) -> Result<ClientStream> {
        if timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::Transport("TLS timeout exceeds clock range".into()))?;
        let result = timeout_at(&AsyncIoClock, deadline, async {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let raw = self.raw.connect(server, remaining).await?;
            let connector = futures_rustls::TlsConnector::from(Arc::clone(&self.config));
            connector
                .connect(self.server_name.clone(), raw)
                .await
                .map_err(|error| Error::Tls(error.to_string()))
        })
        .await;
        match result {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }
}

mod pipelined;
pub use pipelined::{PipelinedTlsProvider, TlsReadHalf, TlsWriteHalf};

pub(crate) struct TlsStream<T>(pub(crate) T);
#[async_trait]
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ByteStream for TlsStream<T> {
    async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
        bounded(timeout, async {
            self.0.write_all(data).await?;
            self.0.flush().await
        })
        .await
    }
    async fn read_exact(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<()> {
        bounded(timeout, async {
            self.0.read_exact(buffer).await.map(|_| ())
        })
        .await
    }
}

#[async_trait]
impl StreamProvider for TlsStreamProvider {
    fn sleep(&self, duration: Duration) -> crate::executor::BoxTask {
        super::async_io_provider::sleep(duration)
    }

    async fn connect(&self, server: SocketAddr, timeout: Duration) -> Result<Box<dyn ByteStream>> {
        Ok(Box::new(TlsStream(self.open_tls(server, timeout).await?)))
    }
}

#[cfg(all(test, any(feature = "tls-ring", feature = "tls-aws-lc")))]
mod tests;
