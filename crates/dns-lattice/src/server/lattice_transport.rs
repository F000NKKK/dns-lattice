//! Inbound UDP using the shared transport socket contract.

use std::net::SocketAddr;

use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use transport_lattice::platform::{UdpBind, UdpSocket};

use super::DatagramListener;

/// DNS listener over any Transport Lattice datagram socket.
pub struct TransportDatagramListener<S>(S);

impl<S: UdpSocket> TransportDatagramListener<S> {
    /// Takes ownership of an already bound socket.
    pub fn new(socket: S) -> Self {
        Self(socket)
    }

    /// Binds an endpoint using the caller's provider.
    pub async fn bind<P: UdpBind<Socket = S>>(provider: &P, address: SocketAddr) -> Result<Self> {
        Ok(Self(provider.bind(address).await.map_err(transport)?))
    }

    /// Returns the actual local endpoint.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.0.local_addr().map_err(transport)
    }
}

fn transport(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

#[async_trait]
impl<S: UdpSocket> DatagramListener for TransportDatagramListener<S> {
    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let received = self.0.recv_from(buffer).await.map_err(transport)?;
            if received.len > buffer.len() {
                return Err(Error::Transport("invalid UDP receive length".into()));
            }
            if !received.truncated {
                return Ok((received.len, received.peer));
            }
            // Never hand a partially received message to the DNS parser.
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        }
    }

    async fn send_to(&self, data: &[u8], destination: SocketAddr) -> Result<()> {
        self.0.send_to(data, destination).await.map_err(transport)
    }
}
