use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

// ---- fake connector ---------------------------------------------------

/// What a test can observe about one fake connection.
#[derive(Default)]
struct ConnProbe {
    alive_flag: AtomicBool,
    closed: AtomicBool,
    peer_closed_flag: AtomicBool,
}

struct FakeConn {
    probe: Arc<ConnProbe>,
}

/// A connector whose connects wait on a gate, can fail, and are counted.
struct Fake {
    connects: AtomicUsize,
    gate: tokio::sync::Semaphore,
    gated: AtomicBool,
    fail: AtomicBool,
    probes: Mutex<Vec<Arc<ConnProbe>>>,
    dropped_connect: Arc<AtomicBool>,
    hang: AtomicBool,
    hooks: Mutex<Vec<PoolHooks>>,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Fake {
            connects: AtomicUsize::new(0),
            gate: tokio::sync::Semaphore::new(0),
            gated: AtomicBool::new(false),
            fail: AtomicBool::new(false),
            probes: Mutex::new(Vec::new()),
            dropped_connect: Arc::new(AtomicBool::new(false)),
            hang: AtomicBool::new(false),
            hooks: Mutex::new(Vec::new()),
        })
    }

    fn gated() -> Arc<Self> {
        let fake = Fake::new();
        fake.gated.store(true, Ordering::SeqCst);
        fake
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    fn open_gate(&self, n: usize) {
        self.gate.add_permits(n);
    }

    fn probe(&self, i: usize) -> Arc<ConnProbe> {
        Arc::clone(&lock(&self.probes)[i])
    }
}

struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Connector for Fake {
    type Conn = FakeConn;

    async fn connect(&self, hooks: PoolHooks) -> Result<FakeConn> {
        lock(&self.hooks).push(hooks);
        let _flag = SetOnDrop(Arc::clone(&self.dropped_connect));
        self.connects.fetch_add(1, Ordering::SeqCst);
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.gated.load(Ordering::SeqCst) {
            self.gate.acquire().await.expect("gate open").forget();
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(Error::Transport("connect refused".to_string()));
        }
        let probe = Arc::new(ConnProbe::default());
        probe.alive_flag.store(true, Ordering::SeqCst);
        lock(&self.probes).push(Arc::clone(&probe));
        Ok(FakeConn { probe })
    }

    fn is_alive(&self, conn: &FakeConn) -> bool {
        conn.probe.alive_flag.load(Ordering::SeqCst)
    }

    fn close(&self, conn: &FakeConn) {
        conn.probe.closed.store(true, Ordering::SeqCst);
    }

    fn peer_closed(&self, conn: &FakeConn) -> bool {
        conn.probe.peer_closed_flag.load(Ordering::SeqCst)
    }
}

fn config(connections: usize, in_flight: usize) -> PoolConfig {
    PoolConfig::new()
        .max_connections(connections)
        .max_in_flight(in_flight)
}

fn pool_with(config: PoolConfig, fake: &Arc<Fake>) -> Arc<Pool<Fake>> {
    Arc::new(Pool::new(
        config,
        Arc::clone(fake),
        Duration::from_secs(5),
        "tcp",
        "192.0.2.1:53",
    ))
}

fn deadline() -> Instant {
    LegacyClock.now() + Duration::from_secs(30)
}

async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

fn permits<K: Connector>(pool: &Pool<K>) -> usize {
    pool.shared.admission.available_permits()
}

// ---- configuration ----------------------------------------------------

#[test]
fn config_defaults() {
    let c = PoolConfig::new();
    assert!(c.is_enabled());
    assert_eq!(c.max_connections_value(), 4);
    assert_eq!(c.max_in_flight_value(), 64);
    assert_eq!(c.idle_timeout_value(), Duration::from_secs(20));
    assert_eq!(c.max_lifetime_value(), Some(Duration::from_secs(600)));
    assert_eq!(c.capacity(), 256);
    let d = PoolConfig::default();
    assert_eq!(d.capacity(), c.capacity());
    assert!(d.is_enabled());
}

#[test]
fn config_disabled_stays_disabled_through_builders() {
    let c = PoolConfig::disabled();
    assert!(!c.is_enabled());
    let c = c.max_connections(8).max_in_flight(8);
    assert!(!c.is_enabled());
    assert_eq!(c.max_connections_value(), 8);
}

#[test]
fn config_clamps() {
    assert_eq!(
        PoolConfig::new().max_connections(0).max_connections_value(),
        1
    );
    assert_eq!(
        PoolConfig::new()
            .max_connections(16)
            .max_connections_value(),
        16
    );
    assert_eq!(
        PoolConfig::new()
            .max_connections(17)
            .max_connections_value(),
        16
    );
    assert_eq!(
        PoolConfig::new()
            .max_connections(usize::MAX)
            .max_connections_value(),
        16
    );
    assert_eq!(PoolConfig::new().max_in_flight(0).max_in_flight_value(), 1);
    assert_eq!(
        PoolConfig::new().max_in_flight(256).max_in_flight_value(),
        256
    );
    assert_eq!(
        PoolConfig::new().max_in_flight(257).max_in_flight_value(),
        256
    );
    assert_eq!(
        PoolConfig::new()
            .max_in_flight(usize::MAX)
            .max_in_flight_value(),
        256
    );
    assert_eq!(
        PoolConfig::new()
            .idle_timeout(Duration::ZERO)
            .idle_timeout_value(),
        Duration::from_secs(1)
    );
    assert_eq!(
        PoolConfig::new()
            .idle_timeout(Duration::from_millis(999))
            .idle_timeout_value(),
        Duration::from_secs(1)
    );
    assert_eq!(
        PoolConfig::new()
            .idle_timeout(Duration::from_secs(90))
            .idle_timeout_value(),
        Duration::from_secs(90)
    );
    assert_eq!(
        PoolConfig::new().max_lifetime(None).max_lifetime_value(),
        None
    );
    assert_eq!(
        PoolConfig::new()
            .max_lifetime(Some(Duration::ZERO))
            .max_lifetime_value(),
        Some(Duration::from_secs(1))
    );
    assert_eq!(config(16, 256).capacity(), 4096);
}

#[test]
fn stats_default_is_all_zero() {
    let s = PoolStats::default();
    assert_eq!(s.connections_open(), 0);
    assert_eq!(s.connections_opened(), 0);
    assert_eq!(s.closed_idle(), 0);
    assert_eq!(s.closed_lifetime(), 0);
    assert_eq!(s.closed_error(), 0);
    assert_eq!(s.in_flight(), 0);
    assert_eq!(s.queries(), 0);
    assert_eq!(s.reused_queries(), 0);
    assert_eq!(s.retries(), 0);
    assert_eq!(s.queued(), 0);
    assert_eq!(s.unsolicited(), 0);
}

mod admission;
mod lifecycle;
mod observability;

#[tokio::test(start_paused = true)]
async fn pool_respects_explicit_runtime_clock_and_scheduler() {
    struct ShiftedRuntime {
        spawned: AtomicUsize,
    }

    impl Clock for ShiftedRuntime {
        fn now(&self) -> Instant {
            LegacyClock.now() + Duration::from_secs(100)
        }

        fn sleep_until(&self, deadline: Instant) -> impl Future<Output = ()> + Send + '_ {
            tokio::time::sleep_until(tokio::time::Instant::from_std(
                deadline - Duration::from_secs(100),
            ))
        }
    }

    impl TaskSpawner for ShiftedRuntime {
        type Handle = TestTokioTask;

        fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) -> Self::Handle {
            self.spawned.fetch_add(1, Ordering::SeqCst);
            TokioSpawner.spawn_task(task)
        }
    }

    let fake = Fake::new();
    let runtime = Arc::new(ShiftedRuntime {
        spawned: AtomicUsize::new(0),
    });
    let pool = RuntimePool::with_runtime(
        config(1, 1),
        Arc::clone(&fake),
        Duration::from_secs(5),
        "tcp",
        "192.0.2.1:53",
        Arc::clone(&runtime),
    );
    assert!(matches!(
        pool.acquire(runtime.now()).await,
        Err(Error::Timeout)
    ));
    assert_eq!(runtime.spawned.load(Ordering::SeqCst), 0);
    let lease = pool
        .acquire(runtime.now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(fake.connects(), 1);
    assert_eq!(runtime.spawned.load(Ordering::SeqCst), 2);
    drop(lease);
    tokio::time::advance(Duration::from_secs(21)).await;
    settle().await;
    pool.sweep();
    assert_eq!(pool.stats().connections_open(), 0);
}
