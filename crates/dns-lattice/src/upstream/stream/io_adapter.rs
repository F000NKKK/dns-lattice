//! Legacy Tokio bridge for the shared concrete async I/O contract.

use async_lattice::io::{AsyncRead, AsyncWrite};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) struct Reader<R>(pub(super) R);

impl<R: tokio::io::AsyncRead + Unpin + Send> AsyncRead for Reader<R> {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        // Tokio's read_buf fills the existing spare capacity without staging
        // or initializing unused bytes.
        self.0.read_buf(buffer).await
    }
}

pub(super) struct Writer<W>(pub(super) W);

impl<W: tokio::io::AsyncWrite + Unpin + Send> AsyncWrite for Writer<W> {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.0.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn append_preserves_existing_bytes_and_allocation() {
        let (mut peer, stream) = tokio::io::duplex(16);
        peer.write_all(&[3, 4]).await.unwrap();
        let mut reader = Reader(stream);
        let mut buffer = Vec::with_capacity(16);
        buffer.extend_from_slice(&[1, 2]);
        let address = buffer.as_ptr();
        assert_eq!(reader.read_append(&mut buffer).await.unwrap(), 2);
        assert_eq!(buffer, [1, 2, 3, 4]);
        assert_eq!(buffer.as_ptr(), address);
    }
}
