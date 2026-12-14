use super::*;

use std::{
    future::poll_fn,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
};

use async_lattice::{native::Runtime, runtime::oneshot};

#[test]
fn connect_signal_wakes_followers_without_a_tokio_runtime() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let signal = Arc::new(ConnectSignal::new());
    let publisher = ConnectPublisher(Arc::clone(&signal));
    let mut first = Box::pin(signal.wait());
    let mut second = Box::pin(signal.wait());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));
    assert!(matches!(second.as_mut().poll(&mut context), Poll::Pending));
    drop(first);
    publisher.0.publish(Err(Error::NoRoute));
    drop(publisher);
    assert!(matches!(
        crate::test_runtime::run(second),
        Err(Error::NoRoute)
    ));
    assert!(matches!(
        crate::test_runtime::run(signal.wait()),
        Err(Error::NoRoute)
    ));
}

#[test]
fn dropping_connect_publisher_wakes_waiters_with_abandoned_error() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let signal = Arc::new(ConnectSignal::new());
    let publisher = ConnectPublisher(Arc::clone(&signal));
    let mut wait = Box::pin(signal.wait());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(wait.as_mut().poll(&mut context), Poll::Pending));
    drop(publisher);
    assert!(
        matches!(crate::test_runtime::run(wait), Err(Error::Transport(message)) if message.contains("abandoned"))
    );
}

struct GatedConnector {
    attempts: AtomicUsize,
    gate: Mutex<Option<Gate>>,
}

struct Gate {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl Connector for GatedConnector {
    type Conn = usize;

    async fn connect(&self, _: PoolHooks) -> Result<Self::Conn> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        let gate = lock(&self.gate).take();
        if let Some(gate) = gate {
            gate.entered.send(()).unwrap();
            gate.release.await.unwrap();
        }
        Ok(attempt)
    }

    fn is_alive(&self, _: &Self::Conn) -> bool {
        true
    }
}

async fn assert_pending<T>(mut future: Pin<&mut impl Future<Output = T>>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await
}

#[test]
fn native_pool_connect_survives_cancelling_the_first_waiter() {
    let (entered, started) = oneshot::channel();
    let (release, gate) = oneshot::channel();
    let connector = Arc::new(GatedConnector {
        attempts: AtomicUsize::new(0),
        gate: Mutex::new(Some(Gate {
            entered,
            release: gate,
        })),
    });
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    crate::test_runtime::drive(&mut runtime, async {
        let pool = RuntimePool::with_runtime(
            PoolConfig::new().max_connections(1).max_in_flight(2),
            Arc::clone(&connector),
            Duration::from_secs(5),
            "tcp",
            "192.0.2.1:53",
            Arc::clone(&clock),
        );
        let deadline = clock.now() + Duration::from_secs(3);
        let mut leader = Box::pin(pool.acquire(deadline));
        assert_pending(leader.as_mut()).await;
        started.await.unwrap();
        let mut follower = Box::pin(pool.acquire(deadline));
        assert_pending(follower.as_mut()).await;
        assert_eq!(pool.shared.admission.available_permits(), 0);

        // Cancel only the first acquire future, not the pool-owned connect.
        drop(leader);
        assert_eq!(pool.shared.admission.available_permits(), 1);
        assert_eq!(connector.attempts.load(Ordering::SeqCst), 1);
        release.send(()).unwrap();
        let lease = follower.await.unwrap();
        assert_eq!(**lease.conn(), 1);
        assert!(!lease.is_reused());
        assert_eq!(pool.stats().in_flight(), 1);
        lease.complete();
        assert_eq!(pool.shared.admission.available_permits(), 2);

        let next = pool.acquire(deadline).await.unwrap();
        assert_eq!(**next.conn(), 1);
        assert!(next.is_reused());
        assert_eq!(pool.stats().connections_opened(), 1);
        assert_eq!(pool.stats().reused_queries(), 1);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
