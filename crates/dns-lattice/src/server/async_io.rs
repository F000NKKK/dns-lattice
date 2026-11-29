//! Inbound UDP and TCP listeners backed by the async-io reactor.

use super::{DatagramListener, StreamListener};
use crate::upstream::{ByteStream, async_io_provider::Tcp};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use std::net::{SocketAddr, TcpListener, UdpSocket};

fn transport(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

/// Bound UDP socket driven by `async-io`, independent of the executor.
pub struct AsyncIoDatagramListener(async_io::Async<UdpSocket>);
impl AsyncIoDatagramListener {
    /// Binds a UDP address.
    pub fn bind(address: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(address).map_err(transport)?;
        Ok(Self(async_io::Async::new(socket).map_err(transport)?))
    }
    /// Returns the bound address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.0.get_ref().local_addr().map_err(transport)
    }
}
#[async_trait]
impl DatagramListener for AsyncIoDatagramListener {
    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.0
            .read_with(|socket| socket.recv_from(buffer))
            .await
            .map_err(transport)
    }
    async fn send_to(&self, data: &[u8], destination: SocketAddr) -> Result<()> {
        let len = self
            .0
            .write_with(|socket| socket.send_to(data, destination))
            .await
            .map_err(transport)?;
        if len != data.len() {
            return Err(Error::Transport("short UDP write".into()));
        }
        Ok(())
    }
}

/// Bound TCP listener driven by `async-io`, independent of the executor.
pub struct AsyncIoStreamListener(async_io::Async<TcpListener>);
impl AsyncIoStreamListener {
    /// Binds a TCP address.
    pub fn bind(address: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(address).map_err(transport)?;
        Ok(Self(async_io::Async::new(listener).map_err(transport)?))
    }
    /// Returns the bound address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.0.get_ref().local_addr().map_err(transport)
    }
}
#[async_trait]
impl StreamListener for AsyncIoStreamListener {
    async fn accept(&self) -> Result<(Box<dyn ByteStream>, SocketAddr)> {
        let (stream, peer) = self.0.accept().await.map_err(transport)?;
        Ok((Box::new(Tcp(stream)), peer))
    }
}

#[cfg(test)]
mod tests;

#[cfg(feature = "tls-stream")]
#[async_trait]
impl super::RawStreamListener for AsyncIoStreamListener {
    async fn accept_raw(&self) -> Result<(Box<dyn crate::upstream::AsyncByteStream>, SocketAddr)> {
        let (stream, peer) = self.0.accept().await.map_err(transport)?;
        Ok((Box::new(stream), peer))
    }
}
