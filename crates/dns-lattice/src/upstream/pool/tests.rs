use super::*;
use crate::test_runtime::{ManualExecutor, PermitGate, turn};
use async_lattice::runtime::{
    oneshot,
    scheduler::{TaskHandle, TaskStatus},
};
use std::task::Poll;

type TestPool<K> = RuntimePool<K, ManualExecutor>;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
    gate: PermitGate,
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
            gate: PermitGate::new(0),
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
            self.gate.consume().await;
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

fn pool_with(
    runtime: &ManualExecutor,
    config: PoolConfig,
    fake: &Arc<Fake>,
) -> Arc<TestPool<Fake>> {
    Arc::new(RuntimePool::with_runtime(
        config,
        Arc::clone(fake),
        Duration::from_secs(5),
        "tcp",
        "192.0.2.1:53",
        Arc::new(runtime.clone()),
    ))
}

fn deadline(pool: &TestPool<Fake>) -> Instant {
    pool.shared.runtime.now() + Duration::from_secs(30)
}

async fn settle() {
    for _ in 0..4 {
        turn().await;
    }
}

fn permits<K: Connector>(pool: &TestPool<K>) -> usize {
    pool.shared.admission.available_permits()
}

struct Spawned<T> {
    handle: TaskHandle,
    result: oneshot::Receiver<T>,
}

impl<T> Spawned<T> {
    fn abort(&self) {
        self.handle.cancel();
        assert_eq!(self.handle.status(), TaskStatus::Cancelled);
    }

    async fn join(self) -> std::result::Result<T, oneshot::Closed> {
        self.result.await
    }
}

fn spawn<T: Send + 'static>(
    runtime: &ManualExecutor,
    task: impl Future<Output = T> + Send + 'static,
) -> Spawned<T> {
    let (send, result) = oneshot::channel();
    let handle = runtime.spawn_task(async move {
        let _ = send.send(task.await);
    });
    Spawned { handle, result }
}

async fn at_deadline<F: Future>(
    runtime: &ManualExecutor,
    timeout: Duration,
    future: F,
) -> F::Output {
    let mut future = std::pin::pin!(future);
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    settle().await;
    runtime.advance(timeout - Duration::from_millis(1));
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx)))
            .await
            .is_pending(),
        "must not expire early"
    );
    runtime.advance(Duration::from_millis(1));
    match std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("must expire at its deadline"),
    }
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
