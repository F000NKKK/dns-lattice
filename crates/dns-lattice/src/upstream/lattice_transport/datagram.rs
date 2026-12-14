//! Connected UDP adapter for the existing DNS exchange engine.

use std::{
    future::pending,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use async_lattice::{
    executor::BoxTask,
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use transport_lattice::platform::{ConnectedUdpSocket, UdpConnect};

use crate::upstream::{DatagramProvider, DatagramSocket};

/// DNS datagram provider backed by the common connected UDP contract.
///
/// The injected clock supplies every deadline in the DNS exchange.
pub struct TransportDatagramProvider<P, C> {
    provider: P,
    clock: Arc<C>,
}

impl<P: UdpConnect, C: Clock> TransportDatagramProvider<P, C> {
    /// Injects the socket provider and clock without opening a socket.
    pub fn new(provider: P, clock: Arc<C>) -> Self {
        Self { provider, clock }
    }
}

struct Socket<S, C> {
    socket: S,
    clock: Arc<C>,
    peer: SocketAddr,
}

fn deadline(clock: &impl Clock, timeout: Duration) -> Result<Instant> {
    clock
        .now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Transport("UDP deadline exceeds clock range".into()))
}

fn outcome<T>(result: TimeoutResult<std::io::Result<T>>) -> Result<T> {
    match result {
        TimeoutResult::Value(result) => result.map_err(|error| Error::Transport(error.to_string())),
        TimeoutResult::Elapsed => Err(Error::Timeout),
    }
}

#[async_trait]
impl<P, C> DatagramProvider for TransportDatagramProvider<P, C>
where
    P: UdpConnect,
    P::Socket: 'static,
    C: Clock + 'static,
{
    fn now(&self) -> Instant {
        self.clock.now()
    }

    fn sleep(&self, duration: Duration) -> BoxTask {
        self.now().checked_add(duration).map_or_else(
            || Box::pin(pending::<()>()) as BoxTask,
            |end| self.sleep_until(end),
        )
    }

    fn sleep_until(&self, deadline: Instant) -> BoxTask {
        let clock = Arc::clone(&self.clock);
        Box::pin(async move { clock.sleep_until(deadline).await })
    }

    async fn connect(
        &self,
        local: SocketAddr,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<Box<dyn DatagramSocket>> {
        let deadline = deadline(self.clock.as_ref(), timeout)?;
        let socket = outcome(
            timeout_at(self.clock.as_ref(), deadline, async {
                self.provider.connect(local, server).await
            })
            .await,
        )?;
        Ok(Box::new(Socket {
            socket,
            clock: Arc::clone(&self.clock),
            peer: server,
        }))
    }
}

#[async_trait]
impl<S: ConnectedUdpSocket, C: Clock> DatagramSocket for Socket<S, C> {
    async fn send(&self, data: &[u8], timeout: Duration) -> Result<()> {
        let deadline = deadline(self.clock.as_ref(), timeout)?;
        outcome(
            timeout_at(self.clock.as_ref(), deadline, async {
                self.socket.send(data).await
            })
            .await,
        )
    }

    async fn recv(&self, buffer: &mut [u8], deadline: Instant) -> Result<usize> {
        loop {
            let received = outcome(
                timeout_at(self.clock.as_ref(), deadline, async {
                    self.socket.recv(buffer).await
                })
                .await,
            )?;
            if received.len > buffer.len() {
                return Err(Error::Transport("invalid UDP receive length".into()));
            }
            // Native connected sockets enforce peer filtering. Check the
            // metadata as well for third-party provider implementations.
            if received.peer == self.peer && !received.truncated {
                return Ok(received.len);
            }
            // A stream of discarded packets must not starve other tasks.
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
}
