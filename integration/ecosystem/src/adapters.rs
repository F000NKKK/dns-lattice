//! Exercise actual adapter boundaries in a single non-privileged consumer.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::{Duration, Instant},
};

use futures_core::Stream;
use net_lattice::monitoring::EventReceiver;
use tunnel_lattice::{AsyncPacketIo, Error, PacketIo, PacketPool, Result};

struct ThreadWake(thread::Thread);

impl Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// A bounded test-only driver. No application async runtime is needed to
/// exercise the adapters, and a lost wake fails rather than hanging CI.
fn next<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let waker = Waker::from(Arc::new(ThreadWake(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(item) = Pin::new(&mut *stream).poll_next(&mut cx) {
            return item;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "stream did not make progress");
        thread::park_timeout(remaining);
    }
}

#[test]
fn blocking_net_adapter_delivers_fifo_and_terminal_error() {
    let (sender, receiver) = EventReceiver::bounded();
    let mut stream = net_lattice_async::from_receiver(receiver);
    assert!(sender.send(1_u8, 0));
    assert!(sender.send(2_u8, 0));
    assert!(sender.send_error(net_lattice::Error::InvalidState));
    drop(sender);
    assert_eq!(next(&mut stream).unwrap().unwrap(), 1);
    assert_eq!(next(&mut stream).unwrap().unwrap(), 2);
    assert!(matches!(
        next(&mut stream),
        Some(Err(net_lattice::Error::InvalidState))
    ));
    assert!(next(&mut stream).is_none());
}

#[test]
fn dropping_net_adapter_disconnects_its_source() {
    let (sender, receiver) = EventReceiver::bounded();
    let stream = net_lattice_async::from_receiver(receiver);
    drop(stream);
    assert!(!sender.send(1_u8, 0));
}

#[derive(Default)]
struct TwoPackets {
    calls: AtomicUsize,
}

impl PacketIo for TwoPackets {
    fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        match call {
            0 | 1 => {
                buf[0] = (call + 1) as u8;
                Ok(1)
            }
            _ => Err(Error::Disconnected),
        }
    }

    fn send(&self, buf: &[u8]) -> Result<usize> {
        Ok(buf.len())
    }
}

impl AsyncPacketIo for TwoPackets {
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        PacketIo::recv(self, buf)
    }

    async fn send(&self, buf: &[u8]) -> Result<usize> {
        PacketIo::send(self, buf)
    }
}

#[derive(Default)]
struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn native_tunnel_waiter_wakes_when_a_held_slot_is_released() {
    let pool = PacketPool::new(1, 16).unwrap();
    let device = Arc::new(TwoPackets::default());
    let mut stream =
        tunnel_lattice_async::from_async_device_with_pool(device.clone(), pool.clone());
    let first = next(&mut stream).unwrap().unwrap();
    assert_eq!(&*first, &[1]);
    assert_eq!(pool.available(), 0);

    let counter = Arc::new(CountWake::default());
    let waker = Waker::from(counter.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut stream).poll_next(&mut cx).is_pending());
    assert_eq!(device.calls.load(Ordering::SeqCst), 1);

    drop(first);
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    let second = next(&mut stream).unwrap().unwrap();
    assert_eq!(&*second, &[2]);
    drop(second);

    assert!(matches!(
        next(&mut stream),
        Some(Err(Error::Disconnected))
    ));
    assert!(next(&mut stream).is_none());
    assert_eq!(pool.available(), 1);
}

#[test]
fn blocking_tunnel_bridge_preserves_packet_backpressure() {
    let pool = PacketPool::new(1, 16).unwrap();
    let device = Arc::new(TwoPackets::default());
    let mut stream = tunnel_lattice_async::from_device_with_pool(device.clone(), pool.clone());
    let first = next(&mut stream).unwrap().unwrap();
    assert_eq!(&*first, &[1]);
    assert_eq!(pool.available(), 0);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut stream).poll_next(&mut cx).is_pending());
    assert_eq!(device.calls.load(Ordering::SeqCst), 1);

    drop(first);
    let second = next(&mut stream).unwrap().unwrap();
    assert_eq!(&*second, &[2]);
    drop(second);
    assert!(matches!(
        next(&mut stream),
        Some(Err(Error::Disconnected))
    ));
    assert!(next(&mut stream).is_none());
    assert_eq!(pool.available(), 1);
}
