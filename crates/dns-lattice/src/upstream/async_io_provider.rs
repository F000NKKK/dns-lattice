//! Runtime-independent socket provider built on the `async-io` reactor.

use super::{ByteStream, DatagramProvider, DatagramSocket, StreamProvider};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use std::{
    future::Future,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    task::Poll,
    time::{Duration, Instant},
};

/// Provides connected UDP and TCP sockets with `async-io`, independently of
/// the executor polling the returned futures. TCP and UDP backends retain
/// their own framing, validation, caching and fallback responsibilities.
///
/// ```
/// use std::{sync::Arc, time::Duration};
/// use dns_lattice::upstream::{AsyncIoProvider, DatagramBackend, StreamBackend,
///     TcpBackendConfig, UdpBackendConfig};
/// let server = "127.0.0.1:53".parse().unwrap();
/// let io = Arc::new(AsyncIoProvider);
/// let tcp = StreamBackend::new(TcpBackendConfig {
///     server, connect_timeout: Duration::from_secs(2), read_timeout: Duration::from_secs(2),
/// }, io.clone()).with_idle_pool(4, Duration::from_secs(30));
/// let udp = DatagramBackend::new(UdpBackendConfig {
///     server, timeout: Duration::from_secs(2), bind_addr: None,
/// }, io, Arc::new(tcp));
/// # let _ = udp;
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct AsyncIoProvider;

pub(crate) fn sleep(duration: Duration) -> crate::executor::BoxTask {
    let timer = async_io::Timer::after(duration);
    Box::pin(async move {
        timer.await;
    })
}

pub(crate) async fn bounded<T>(
    duration: Duration,
    operation: impl Future<Output = std::io::Result<T>>,
) -> Result<T> {
    if duration.is_zero() {
        return Err(Error::Timeout);
    }
    let deadline = Instant::now()
        .checked_add(duration)
        .ok_or_else(|| Error::Transport("I/O timeout exceeds clock range".into()))?;
    let mut operation = std::pin::pin!(operation);
    let mut timer = std::pin::pin!(async_io::Timer::at(deadline));
    std::future::poll_fn(|cx| {
        if Instant::now() >= deadline {
            return Poll::Ready(Err(Error::Timeout));
        }
        if let Poll::Ready(value) = operation.as_mut().poll(cx) {
            if Instant::now() >= deadline {
                return Poll::Ready(Err(Error::Timeout));
            }
            return Poll::Ready(value.map_err(|error| Error::Transport(error.to_string())));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Error::Timeout));
        }
        Poll::Pending
    })
    .await
}

struct Udp(async_io::Async<UdpSocket>);
#[async_trait]
impl DatagramSocket for Udp {
    async fn send(&self, data: &[u8], timeout: Duration) -> Result<()> {
        let written = bounded(timeout, self.0.write_with(|socket| socket.send(data))).await?;
        if written != data.len() {
            return Err(Error::Transport("short UDP write".into()));
        }
        Ok(())
    }
    async fn recv(&self, buffer: &mut [u8], deadline: Instant) -> Result<usize> {
        bounded(
            deadline.saturating_duration_since(Instant::now()),
            self.0.read_with(|socket| socket.recv(buffer)),
        )
        .await
    }
}

#[async_trait]
impl DatagramProvider for AsyncIoProvider {
    fn sleep(&self, duration: Duration) -> crate::executor::BoxTask {
        sleep(duration)
    }

    async fn connect(
        &self,
        local: SocketAddr,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<Box<dyn DatagramSocket>> {
        if timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let started = Instant::now();
        let socket = UdpSocket::bind(local).map_err(|error| Error::Transport(error.to_string()))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| Error::Transport(error.to_string()))?;
        socket
            .connect(server)
            .map_err(|error| Error::Transport(error.to_string()))?;
        if started.elapsed() >= timeout {
            return Err(Error::Timeout);
        }
        Ok(Box::new(Udp(
            async_io::Async::new(socket).map_err(|error| Error::Transport(error.to_string()))?
        )))
    }
}

pub(crate) struct Tcp(pub(crate) async_io::Async<TcpStream>);
#[async_trait]
impl ByteStream for Tcp {
    async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
        bounded(timeout, async {
            let mut remaining = data;
            while !remaining.is_empty() {
                let written = self
                    .0
                    .write_with(|mut socket| socket.write(remaining))
                    .await?;
                if written == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                remaining = &remaining[written..];
            }
            Ok(())
        })
        .await
    }
    async fn read_exact(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<()> {
        bounded(timeout, async {
            let mut remaining = buffer;
            while !remaining.is_empty() {
                let count = self
                    .0
                    .read_with(|mut socket| socket.read(remaining))
                    .await?;
                if count == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                remaining = &mut remaining[count..];
            }
            Ok(())
        })
        .await
    }
}

#[async_trait]
impl StreamProvider for AsyncIoProvider {
    fn sleep(&self, duration: Duration) -> crate::executor::BoxTask {
        sleep(duration)
    }

    async fn connect(&self, server: SocketAddr, timeout: Duration) -> Result<Box<dyn ByteStream>> {
        let stream = bounded(timeout, async_io::Async::<TcpStream>::connect(server)).await?;
        Ok(Box::new(Tcp(stream)))
    }
}

#[cfg(test)]
mod tests;
