//! Executor-independent inbound socket contracts and DNS framing.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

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
    /// Each complete frame read and frame write has its own I/O timeout.
    /// Reading the length prefix and body shares one deadline. EOF, malformed
    /// frames, timeouts and I/O failures end the connection with an error. Dropping
    /// the future cancels it; the caller must then discard the stream.
    pub async fn serve_stream(
        &self,
        mut stream: Box<dyn ByteStream>,
        io_timeout: Duration,
    ) -> Result<()> {
        let mut payload = Vec::new();
        let mut frame = Vec::new();
        loop {
            read_frame(stream.as_mut(), &mut payload, io_timeout).await?;
            let response = self
                .handle_stream_message(&payload)
                .await
                .ok_or_else(|| Error::Transport("malformed or unencodable DNS message".into()))?;
            let length = u16::try_from(response.len()).map_err(|_| Error::MessageTooLong)?;
            frame.clear();
            frame.reserve(response.len() + 2);
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&response);
            let deadline = frame_deadline(io_timeout)?;
            stream.write_all(&frame, remaining(deadline)?).await?;
            remaining(deadline)?;
        }
    }
}

fn frame_deadline(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Transport("stream timeout exceeds clock range".into()))
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(budget)
    }
}

async fn read_frame(
    stream: &mut dyn ByteStream,
    payload: &mut Vec<u8>,
    timeout: Duration,
) -> Result<()> {
    let deadline = frame_deadline(timeout)?;
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix, remaining(deadline)?).await?;
    remaining(deadline)?;
    payload.resize(usize::from(u16::from_be_bytes(prefix)), 0);
    // Recompute after resizing: allocation is also inside the frame budget.
    stream
        .read_exact(payload, remaining(deadline)?)
        .await?;
    remaining(deadline)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ScriptedStream {
        reads: usize,
        expire_after_prefix: bool,
    }

    #[async_trait]
    impl ByteStream for ScriptedStream {
        async fn write_all(&mut self, _: &[u8], _: Duration) -> Result<()> {
            unreachable!("frame reader does not write")
        }

        async fn read_exact(&mut self, data: &mut [u8], timeout: Duration) -> Result<()> {
            self.reads += 1;
            if self.reads % 2 == 1 {
                data.copy_from_slice(&3u16.to_be_bytes());
                if self.expire_after_prefix {
                    // Deliberately return late to ensure the caller rejects
                    // a provider completion beyond its frame deadline.
                    std::thread::sleep(timeout.saturating_add(Duration::from_millis(1)));
                }
            } else {
                data.fill(7);
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn frame_buffer_is_reused_and_zero_budget_does_not_read() {
        let mut stream = ScriptedStream {
            reads: 0,
            expire_after_prefix: false,
        };
        let mut payload = Vec::with_capacity(64);
        let allocation = payload.as_ptr();
        assert!(matches!(
            read_frame(&mut stream, &mut payload, Duration::ZERO).await,
            Err(Error::Timeout)
        ));
        assert_eq!(stream.reads, 0);
        for _ in 0..2 {
            read_frame(&mut stream, &mut payload, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(payload, [7, 7, 7]);
            assert_eq!(payload.as_ptr(), allocation);
        }
        assert_eq!(stream.reads, 4);
    }

    #[tokio::test]
    async fn expired_prefix_budget_never_starts_body_read() {
        let mut stream = ScriptedStream {
            reads: 0,
            expire_after_prefix: true,
        };
        let mut payload = Vec::new();
        assert!(matches!(
            read_frame(&mut stream, &mut payload, Duration::from_millis(50)).await,
            Err(Error::Timeout)
        ));
        assert_eq!(stream.reads, 1);
        assert!(payload.is_empty());
    }
}
