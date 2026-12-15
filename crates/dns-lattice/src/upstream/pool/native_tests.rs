use super::*;

use std::{
    future::poll_fn,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
};

use async_lattice::{
    native::{Runtime, RuntimeHandle},
    runtime::oneshot,
};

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
    closed: Mutex<Option<oneshot::Sender<usize>>>,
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

    fn close(&self, conn: &Self::Conn) {
        if let Some(closed) = lock(&self.closed).take() {
            let _ = closed.send(*conn);
        }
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
        closed: Mutex::new(None),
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

/// A logical clock driven explicitly by the test. The actual tasks still
/// run on Async Lattice and use its ordinary task ownership.
struct ManualPoolRuntime {
    executor: RuntimeHandle,
    now: Mutex<Instant>,
    changed: ChangeSignal,
    spawned: AtomicUsize,
}

impl ManualPoolRuntime {
    fn new(executor: RuntimeHandle) -> Arc<Self> {
        Arc::new(Self {
            executor,
            now: Mutex::new(Instant::now() + Duration::from_secs(100)),
            changed: ChangeSignal::new(),
            spawned: AtomicUsize::new(0),
        })
    }

    fn advance(&self, elapsed: Duration) {
        *lock(&self.now) += elapsed;
        self.changed.notify();
    }
}

impl Clock for ManualPoolRuntime {
    fn now(&self) -> Instant {
        *lock(&self.now)
    }

    async fn sleep_until(&self, deadline: Instant) {
        loop {
            let changed = self.changed.listen();
            if self.now() >= deadline {
                return;
            }
            changed.wait().await;
        }
    }
}

impl TaskSpawner for ManualPoolRuntime {
    type Handle = <RuntimeHandle as TaskSpawner>::Handle;

    fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) -> Self::Handle {
        self.spawned.fetch_add(1, Ordering::SeqCst);
        self.executor.spawn_task(task)
    }
}

#[test]
fn pool_respects_explicit_runtime_clock_and_scheduler() {
    use crate::observability::PoolCloseReason;

    let mut runtime = Runtime::new().unwrap();
    let clock = ManualPoolRuntime::new(runtime.handle());
    let (closed, observed) = oneshot::channel();
    let connector = Arc::new(GatedConnector {
        attempts: AtomicUsize::new(0),
        gate: Mutex::new(None),
        closed: Mutex::new(Some(closed)),
    });
    let recorder = recorder::Recorder::new();
    crate::test_runtime::drive(&mut runtime, async {
        let pool = RuntimePool::with_runtime(
            PoolConfig::new()
                .max_connections(1)
                .max_in_flight(1)
                .idle_timeout(Duration::from_secs(20))
                .observability_sink(recorder.clone()),
            Arc::clone(&connector),
            Duration::from_secs(5),
            "tcp",
            "192.0.2.1:53",
            Arc::clone(&clock),
        );
        let weak = Arc::downgrade(&pool.shared);
        recorder.check_with(move || {
            weak.upgrade()
                .is_none_or(|shared| shared.state.try_lock().is_ok())
        });

        assert!(matches!(
            pool.acquire(clock.now()).await,
            Err(Error::Timeout)
        ));
        assert_eq!(clock.spawned.load(Ordering::SeqCst), 0);
        assert!(recorder.events().is_empty());
        let lease = pool
            .acquire(clock.now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(**lease.conn(), 1);
        assert_eq!(connector.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(clock.spawned.load(Ordering::SeqCst), 2);
        drop(lease);

        clock.advance(Duration::from_secs(19));
        pool.sweep();
        assert_eq!(pool.stats().connections_open(), 1);
        assert!(recorder.closed().is_empty());
        clock.advance(Duration::from_secs(1));
        // Let the janitor wake itself: do not call sweep after this advance.
        assert_eq!(observed.await.unwrap(), 1);
        assert_eq!(pool.stats().connections_open(), 0);
        assert_eq!(pool.stats().closed_idle(), 1);
        assert_eq!(recorder.closed(), [PoolCloseReason::Idle]);
        assert_eq!(recorder.opened(), 1);
        assert_eq!(recorder.checked(), [true; 2]);

        let next = pool
            .acquire(clock.now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(**next.conn(), 2);
        next.complete();
        assert_eq!(recorder.opened(), 2);
        assert_eq!(recorder.checked(), [true; 3]);
        assert_eq!(pool.shared.admission.available_permits(), 1);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_pool_contains_observer_panics_and_reuses_admission() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let connector = Arc::new(GatedConnector {
        attempts: AtomicUsize::new(0),
        gate: Mutex::new(None),
        closed: Mutex::new(None),
    });
    let recorder = recorder::Recorder::panicking();
    let pool = RuntimePool::with_runtime(
        PoolConfig::new()
            .max_connections(1)
            .max_in_flight(1)
            .observability_sink(recorder.clone()),
        Arc::clone(&connector),
        Duration::from_secs(5),
        "tcp",
        "192.0.2.1:53",
        Arc::clone(&clock),
    );
    let weak = Arc::downgrade(&pool.shared);
    recorder.check_with(move || {
        weak.upgrade()
            .is_none_or(|shared| shared.state.try_lock().is_ok())
    });

    crate::test_runtime::drive(&mut runtime, async {
        let deadline = clock.now() + Duration::from_secs(3);
        let first = pool.acquire(deadline).await.unwrap();
        assert_eq!(**first.conn(), 1);
        first.complete();
        pool.record_retry();
        let same = pool.acquire(deadline).await.unwrap();
        assert!(same.is_reused());
        same.mark_dead();
        drop(same);
        assert_eq!(recorder.opened(), 1);
        assert_eq!(recorder.retried(), 1);
        assert_eq!(
            recorder.closed(),
            vec![crate::observability::PoolCloseReason::Error]
        );
        assert_eq!(pool.stats().closed_error(), 1);
        assert_eq!(pool.stats().in_flight(), 0);

        let next = pool.acquire(deadline).await.unwrap();
        assert_eq!(**next.conn(), 2);
        next.complete();
        assert_eq!(recorder.opened(), 2);
        assert_eq!(recorder.checked(), [true; 4]);
        assert_eq!(pool.shared.admission.available_permits(), 1);
    });
    drop(pool);
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_pool_rotates_at_the_lifetime_without_closing_an_active_lease() {
    use crate::observability::PoolCloseReason;

    let mut runtime = Runtime::new().unwrap();
    let clock = ManualPoolRuntime::new(runtime.handle());
    let (closed, observed) = oneshot::channel();
    let connector = Arc::new(GatedConnector {
        attempts: AtomicUsize::new(0),
        gate: Mutex::new(None),
        closed: Mutex::new(Some(closed)),
    });
    let recorder = recorder::Recorder::new();
    let pool = RuntimePool::with_runtime(
        PoolConfig::new()
            .max_connections(1)
            .max_in_flight(2)
            .max_lifetime(Some(Duration::from_secs(60)))
            .observability_sink(recorder.clone()),
        Arc::clone(&connector),
        Duration::from_secs(5),
        "tcp",
        "192.0.2.1:53",
        Arc::clone(&clock),
    );
    let deadline = || clock.now() + Duration::from_secs(3);
    crate::test_runtime::drive(&mut runtime, async {
        pool.acquire(deadline()).await.unwrap().complete();
        let old = pool.acquire(deadline()).await.unwrap();
        assert!(old.is_reused());
        assert_eq!(**old.conn(), 1);
        clock.advance(Duration::from_secs(59));
        let before = pool.acquire(deadline()).await.unwrap();
        assert!(before.is_reused());
        assert_eq!(**before.conn(), 1);
        before.complete();
        assert_eq!(recorder.opened(), 1);
        assert!(recorder.closed().is_empty());

        clock.advance(Duration::from_secs(1));
        let replacement = pool.acquire(deadline()).await.unwrap();
        assert_eq!(**replacement.conn(), 2);
        assert_eq!(**old.conn(), 1);
        assert_eq!(recorder.opened(), 2);
        assert!(
            recorder.closed().is_empty(),
            "old connection is still draining"
        );
        old.complete();
        assert_eq!(observed.await.unwrap(), 1);
        assert_eq!(recorder.closed(), [PoolCloseReason::Lifetime]);
        assert_eq!(pool.stats().closed_lifetime(), 1);
        replacement.complete();
        assert_eq!(pool.shared.admission.available_permits(), 2);
    });
    drop(pool);
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
