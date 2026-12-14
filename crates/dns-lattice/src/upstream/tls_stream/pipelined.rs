//! Split TLS transport for the shared DNS multiplexing engine.

use std::{future::poll_fn, io, net::SocketAddr, pin::Pin, task::Poll, time::Duration};

use async_lattice::io::{AsyncRead, AsyncWrite};
use dns_lattice_core::Result;
use futures_lite::io::{self as futures_io, AsyncRead as FuturesRead, AsyncWriteExt};

use super::{ClientStream, TlsStreamProvider};
use crate::upstream::{DirectStreamDriver, OpenedStream, SplitStreamProvider};

/// DNS-over-TLS provider for the runtime-neutral pipelined backend.
///
/// Uses the existing TLS policy and raw-stream provider. The connection
/// budget includes both raw connection establishment and the TLS handshake.
pub struct PipelinedTlsProvider {
    tls: TlsStreamProvider,
    server: SocketAddr,
    connect_timeout: Duration,
}

impl PipelinedTlsProvider {
    /// Binds the TLS policy to an upstream and a connection budget.
    pub fn new(tls: TlsStreamProvider, server: SocketAddr, connect_timeout: Duration) -> Self {
        Self {
            tls,
            server,
            connect_timeout,
        }
    }
}

/// Read half of an established TLS session.
pub struct TlsReadHalf(futures_io::ReadHalf<ClientStream>);

/// Write half of an established TLS session.
pub struct TlsWriteHalf(futures_io::WriteHalf<ClientStream>);

impl AsyncRead for TlsReadHalf {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        let start = buffer.len();
        let spare = (buffer.capacity() - start).min(8192);
        if spare == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Restore the original length on Pending or error before yielding.
        // Cancellation cannot expose zero-filled bytes as received data.
        poll_fn(|cx| {
            buffer.resize(start + spare, 0);
            let result = Pin::new(&mut self.0).poll_read(cx, &mut buffer[start..]);
            let count = match &result {
                Poll::Ready(Ok(count)) => *count,
                _ => 0,
            };
            buffer.truncate(start + count);
            result
        })
        .await
    }
}

impl AsyncWrite for TlsWriteHalf {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.0.flush().await
    }
}

impl SplitStreamProvider for PipelinedTlsProvider {
    type Reader = TlsReadHalf;
    type Writer = TlsWriteHalf;

    type Driver = DirectStreamDriver;

    async fn open(&self) -> Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let tls = self.tls.open_tls(self.server, self.connect_timeout).await?;
        let (reader, writer) = futures_io::split(tls);
        Ok(OpenedStream::direct(
            TlsReadHalf(reader),
            TlsWriteHalf(writer),
        ))
    }
}
