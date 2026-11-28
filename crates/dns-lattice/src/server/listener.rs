//! Executor-independent inbound socket contracts and DNS framing.

use std::{net::SocketAddr, time::Duration};

use async_trait::async_trait;
use dns_lattice_core::{Error, Result};

use super::RequestHandler;
use crate::upstream::ByteStream;

/// A bound datagram socket. The caller controls the receive loop and task scheduling.
#[async_trait]
pub trait DatagramListener: Send + Sync {
    /// Receives a datagram and its source address.
    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)>;
    /// Sends a complete datagram to its destination.
    async fn send_to(&self, data: &[u8], destination: SocketAddr) -> Result<()>;
}

/// An inbound listener for ordered streams.
#[async_trait]
pub trait StreamListener: Send + Sync {
    /// Accepts a connection and returns its peer address.
    async fn accept(&self) -> Result<(Box<dyn ByteStream>, SocketAddr)>;
}

impl RequestHandler {
    /// Reads, handles and answers one datagram. Malformed messages are dropped.
    ///
    /// Concurrent requests can instead be scheduled individually by calling
    /// [`DatagramListener::recv_from`], [`Self::handle_datagram`] and
    /// [`DatagramListener::send_to`] from the application's own tasks.
    pub async fn serve_datagram_once(&self, socket: &dyn DatagramListener) -> Result<()> {
        let mut buffer = vec![0; 65535];
        let (len, peer) = socket.recv_from(&mut buffer).await?;
        let payload = buffer
            .get(..len)
            .ok_or_else(|| Error::Transport("invalid datagram length from listener".into()))?;
        if let Some(response) = self.handle_datagram(payload).await {
            socket.send_to(&response, peer).await?;
        }
        Ok(())
    }

    /// Serves length-prefixed DNS requests sequentially on one connection.
    ///
    /// Each read or write has its own I/O timeout. EOF, malformed frames,
    /// timeouts and I/O failures end the connection with an error. Dropping
    /// the future cancels it; the caller must then discard the stream.
    pub async fn serve_stream(
        &self,
        mut stream: Box<dyn ByteStream>,
        io_timeout: Duration,
    ) -> Result<()> {
        loop {
            let mut prefix = [0; 2];
            stream.read_exact(&mut prefix, io_timeout).await?;
            let mut payload = vec![0; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut payload, io_timeout).await?;
            let response = self
                .handle_stream_message(&payload)
                .await
                .ok_or_else(|| Error::Transport("malformed or unencodable DNS message".into()))?;
            let length = u16::try_from(response.len()).map_err(|_| Error::MessageTooLong)?;
            let mut frame = Vec::with_capacity(response.len() + 2);
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&response);
            stream.write_all(&frame, io_timeout).await?;
        }
    }
}
