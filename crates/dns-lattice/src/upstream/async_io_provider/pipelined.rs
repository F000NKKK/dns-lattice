//! Split TCP provider for the runtime-neutral pipelined backend.

use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::Arc,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use dns_lattice_core::Result;

use super::bounded;
use crate::upstream::{DirectStreamDriver, OpenedStream, SplitStreamProvider, TcpBackendConfig};

/// Opens TCP streams on the async-io reactor without choosing a scheduler.
///
/// Pair this provider with a caller-owned runtime in
/// [`crate::upstream::PipelinedStreamBackend`].
pub struct AsyncIoTcpProvider {
    config: TcpBackendConfig,
}

impl AsyncIoTcpProvider {
    /// Creates a provider for one upstream address.
    pub fn new(config: TcpBackendConfig) -> Self {
        Self { config }
    }
}

/// Read half of one reactor-registered TCP socket.
pub struct TcpReadHalf(Arc<async_io::Async<TcpStream>>);

/// Write half of the same reactor-registered TCP socket.
pub struct TcpWriteHalf(Arc<async_io::Async<TcpStream>>);

impl AsyncRead for TcpReadHalf {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        let start = buffer.len();
        let spare = (buffer.capacity() - start).min(8192);
        if spare == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Only expose initialized bytes to std::io::Read. Restore the length
        // inside every nonblocking attempt, before the reactor can suspend.
        self.0
            .read_with(|mut socket| {
                buffer.resize(start + spare, 0);
                let result = socket.read(&mut buffer[start..]);
                buffer.truncate(start + result.as_ref().copied().unwrap_or(0));
                result
            })
            .await
    }
}

impl AsyncWrite for TcpWriteHalf {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write_with(|mut socket| socket.write(buffer)).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        // TCP writes go directly to the kernel; there is no user buffer.
        Ok(())
    }
}

impl SplitStreamProvider for AsyncIoTcpProvider {
    type Reader = TcpReadHalf;
    type Writer = TcpWriteHalf;

    type Driver = DirectStreamDriver;

    async fn open(&self) -> Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let socket = bounded(
            self.config.connect_timeout,
            async_io::Async::<TcpStream>::connect(self.config.server),
        )
        .await?;
        let socket = Arc::new(socket);
        Ok(OpenedStream::direct(
            TcpReadHalf(Arc::clone(&socket)),
            TcpWriteHalf(socket),
        ))
    }
}

#[cfg(test)]
mod tests;
