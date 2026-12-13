//! Upstream connection reuse: the public [`PoolConfig`] and [`PoolStats`]
//! types and the transport-independent pool core the connection-reusing
//! backends are built on.
//!
//! # Pool model
//!
//! One pool belongs to exactly one backend instance, so a connection can
//! never be re-targeted to another upstream and two backends never share a
//! connection. A pool hands out [`admission::Lease`]s: a lease is one admitted query on
//! one live connection, and it is released (even if the caller's future is
//! dropped) when the lease is dropped.
//!
//! - **Admission.** A semaphore of `max_connections x max_in_flight` permits
//!   bounds the leases a pool can hold. The semaphore is fair, so callers
//!   over capacity are served in arrival order and give up with
//!   [`Error::Timeout`] when their deadline passes instead of growing
//!   memory. Because the permits equal the total capacity, a caller that
//!   holds a permit can always be placed on a live connection or on one the
//!   pool may still open.
//! - **Choice.** Among live, non-draining connections the pool picks the one
//!   with the fewest leases. A connection below a quarter of
//!   `max_in_flight` (at least 1) is used as is; above that the pool opens
//!   another connection, up to `max_connections`, in the background while
//!   the caller keeps using the least loaded one.
//! - **Connect de-duplication.** At most one connect is in progress per
//!   pool, run in a task the pool owns, so a caller that is dropped never
//!   strands the callers waiting for the same connect. Every waiter receives
//!   the same outcome, and a failure is fanned out as a clone of the error,
//!   so an unreachable upstream costs one attempt per round rather than one
//!   per query. After a failed connect the pool does not start background
//!   scale-up connects for [`SCALE_RETRY_BACKOFF`].
//! - **Lifecycle.** A single janitor task per pool closes connections that
//!   were idle for `idle_timeout` and rotates connections that reached
//!   `max_lifetime`: a connection past its lifetime stops taking new leases
//!   (it is draining) and is closed when its last lease ends or after a
//!   grace period, whichever comes first. A draining connection is not
//!   counted against `max_connections`, so rotation never stalls callers; the
//!   overshoot is bounded by the grace period.
//! - **Ownership.** The pool owns every task it starts through an
//!   abort-on-drop handle, and the tasks hold only weak references back to
//!   it, so dropping the pool aborts them and closes every connection. There
//!   is no reference cycle.
//! - **Locking.** State lives behind one `std` mutex that is only held for
//!   short synchronous sections and never across an `.await` (clippy's
//!   `await_holding_lock` is denied for this module). Registration of a
//!   lease is synchronous, so dropping an `acquire` future at any `.await`
//!   cannot leak a permit or a lease.
//!
//! The wire-id table, [`super::pending_table::PendingTable`], is the per-connection half a
//! multiplexing engine needs: a random-start allocator whose ids are unique
//! among pending and orphaned (cancelled) queries.

#![deny(clippy::await_holding_lock)]

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use async_lattice::executor::{BackgroundTask, TaskGuard};
use async_lattice::runtime::{completion::Completion, semaphore::Semaphore, signal::ChangeSignal};
use dns_lattice_core::{Error, Result};
#[cfg(feature = "doh")]
use tokio::task::AbortHandle;
use async_lattice::runtime::timer::Clock;
#[cfg(all(test, feature = "tokio-runtime"))]
use crate::executor::legacy_timer::LegacyClock;

use async_lattice::executor::TaskSpawner;
use crate::observability::PoolCloseReason;
#[cfg(feature = "doh")]
use crate::executor::TokioTask;
#[cfg(all(test, feature = "tokio-runtime"))]
use crate::executor::{TokioSpawner, TokioTask as TestTokioTask};

mod admission;
mod policy;

pub(crate) use admission::RuntimePool;
#[cfg(feature = "tokio-runtime")]
pub(crate) type Pool<K> = RuntimePool<K, crate::executor::TokioSpawner>;
use policy::Counters;
pub use policy::{PoolConfig, PoolStats};
pub(crate) use policy::PoolHooks;
#[cfg(not(feature = "doh"))]
use policy::PoolObserver;
#[cfg(feature = "doh")]
pub(crate) use policy::PoolObserver;

#[cfg(all(test, feature = "tokio-runtime"))]
pub(crate) mod recorder;
#[cfg(all(test, feature = "tokio-runtime"))]
mod tests;

/// Consecutive deadline expiries on one connection, without a success in
/// between, after which the connection is considered half-open and dropped.
const CONSECUTIVE_TIMEOUT_LIMIT: u32 = 3;
/// How long after a failed connect the pool refuses to start a background
/// scale-up connect, so a failing upstream is not hammered by every query.
pub(crate) const SCALE_RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// Thin legacy-runtime adapter over Async Lattice's owned task guard.
#[cfg(feature = "doh")]
#[derive(Debug)]
pub(crate) struct AbortOnDrop(TaskGuard<TokioTask>);

#[cfg(feature = "doh")]
impl AbortOnDrop {
    /// Wraps `handle` so the task is aborted when the guard is dropped.
    pub(crate) fn new(handle: AbortHandle) -> Self {
        Self(TaskGuard::new(TokioTask::new(handle)))
    }

    /// Whether the task has already completed.
    pub(crate) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    /// Aborts the task now, without waiting for the guard to be dropped.
    pub(crate) fn abort(&self) {
        self.0.cancel();
    }
}

/// How a pool opens, probes and closes the connections of one upstream.
///
/// Implemented once per transport (and by a fake in the tests). The pool owns
/// the connections it opens; the connector only describes how to make and
/// inspect them.
pub(crate) trait Connector: Send + Sync + 'static {
    /// The connection type handed to leases. Its background tasks (readers,
    /// writers, QUIC drivers) should be held through [`TaskGuard`] so they
    /// end when the pool drops the connection.
    type Conn: Send + Sync + 'static;

    /// Opens a new connection. It runs in a task owned by the pool and must
    /// bound itself with the transport's own connect timeout (a transport
    /// must pass its `connect_timeout` here): a connect that never completes
    /// would keep every caller waiting until its own deadline, and the pool
    /// only stops the connect when the pool is dropped. `hooks` lets the
    /// connection's tasks report to the pool's counters.
    fn connect(&self, hooks: PoolHooks) -> impl Future<Output = Result<Self::Conn>> + Send;

    /// Whether the connection is still usable. It is called while the pool's
    /// state lock is held, so it must be a cheap, synchronous check that
    /// never blocks.
    fn is_alive(&self, conn: &Self::Conn) -> bool;

    /// Closes a connection the pool has retired (idle, rotated, failed or at
    /// pool drop). It is called outside the pool's state lock and must not
    /// block; the default does nothing, relying on dropping the connection.
    fn close(&self, conn: &Self::Conn) {
        let _ = conn;
    }

    /// Whether a connection that is no longer alive was ended by the peer
    /// (end of stream, reset, a close frame) rather than by a local or
    /// protocol failure. Only used to tell [`PoolCloseReason::PeerClosed`]
    /// from [`PoolCloseReason::Error`] in events; like
    /// [`is_alive`](Self::is_alive) it runs under the pool's state lock and
    /// must be cheap and synchronous. The default says no.
    fn peer_closed(&self, conn: &Self::Conn) -> bool {
        let _ = conn;
        false
    }
}

/// The outcome of the connect in progress: `None` until it finishes.
/// One-shot connection result shared by all callers waiting for this attempt.
struct ConnectSignal {
    completed: Completion<Result<()>>,
}

impl ConnectSignal {
    fn new() -> Self {
        Self {
            completed: Completion::new(),
        }
    }

    fn publish(&self, outcome: Result<()>) {
        let _ = self.completed.complete(outcome);
    }

    async fn wait(&self) -> Result<()> {
        self.completed.wait().await.clone()
    }
}

/// Publishes an abandonment if the connection owner disappears unexpectedly.
struct ConnectPublisher(Arc<ConnectSignal>);

impl Drop for ConnectPublisher {
    fn drop(&mut self) {
        if self.0.completed.get().is_none() {
            self.0.publish(Err(Error::Transport(
                "upstream connection attempt was abandoned".to_string(),
            )));
        }
    }
}

/// The connect currently in progress.
struct Connecting<H: BackgroundTask> {
    epoch: u64,
    tx: ConnectPublisher,
    // Held for abort-on-drop only.
    _task: TaskGuard<H>,
}

/// Bookkeeping for one open connection.
struct Entry<C> {
    id: u64,
    conn: Arc<C>,
    opened_at: Instant,
    last_active: Instant,
    in_flight: usize,
    /// The connection has completed at least one query.
    answered: bool,
    /// Consecutive deadline expiries since the last success.
    timeouts: u32,
    /// Set once the connection passed its maximum lifetime.
    draining_since: Option<Instant>,
}

/// Why a connection was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseReason {
    Idle,
    Lifetime,
    Error,
}

/// Mutable pool state, guarded by [`Shared::state`].
struct State<C, H: BackgroundTask> {
    entries: Vec<Entry<C>>,
    next_entry_id: u64,
    next_epoch: u64,
    connecting: Option<Connecting<H>>,
    last_connect_failure: Option<Instant>,
    janitor: Option<TaskGuard<H>>,
    /// The instant the janitor is currently sleeping until, so a lease that
    /// ends earlier than that can wake it.
    janitor_deadline: Option<Instant>,
}

/// What the choice step decided for one caller.
enum Pick {
    /// Lease the connection at `idx`; also start a background connect when
    /// `scale_up` is set.
    Use { idx: usize, scale_up: bool },
    /// No connection has room: wait for the connect in progress, starting one
    /// first when `start` is set.
    Wait { start: bool },
    /// Neither a connection with room nor room for a new one. The admission
    /// semaphore makes this unreachable; it is reported as a transport error
    /// rather than a panic.
    Exhausted,
}

/// Connections retired under the state lock, with the reason to report; they
/// are closed and reported after the lock is released.
type Closing<C> = Vec<(Arc<C>, PoolCloseReason)>;

/// Scheduler and matching clock for pool-owned background work.
/// Task handles must remain valid in independently scheduled tasks.
pub(crate) trait PoolRuntime: Clock + TaskSpawner<Handle: 'static> + 'static {}

impl<R: Clock + TaskSpawner<Handle: 'static> + 'static> PoolRuntime for R {}

struct Shared<K: Connector, R: PoolRuntime> {
    config: PoolConfig,
    observer: PoolObserver,
    drain_grace: Duration,
    connector: Arc<K>,
    admission: Arc<Semaphore>,
    runtime: Arc<R>,
    state: Mutex<State<K::Conn, R::Handle>>,
    counters: Counters,
    wake: Arc<ChangeSignal>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn after(instant: Instant, duration: Duration) -> Option<Instant> {
    instant.checked_add(duration)
}

impl<K: Connector, R: PoolRuntime> Shared<K, R> {
    fn retire(
        &self,
        st: &mut State<K::Conn, R::Handle>,
        idx: usize,
        reason: CloseReason,
        closing: &mut Closing<K::Conn>,
    ) {
        let entry = st.entries.remove(idx);
        Counters::drop_one(&self.counters.open);
        let counter = match reason {
            CloseReason::Idle => &self.counters.closed_idle,
            CloseReason::Lifetime => &self.counters.closed_lifetime,
            CloseReason::Error => &self.counters.closed_error,
        };
        Counters::bump(counter);
        let reported = match reason {
            CloseReason::Idle => PoolCloseReason::Idle,
            CloseReason::Lifetime => PoolCloseReason::Lifetime,
            CloseReason::Error if self.connector.peer_closed(&entry.conn) => {
                PoolCloseReason::PeerClosed
            }
            CloseReason::Error => PoolCloseReason::Error,
        };
        closing.push((entry.conn, reported));
    }

    /// Retires every connection that is dead, idle, past its lifetime and
    /// idle, or draining past its grace period, and marks connections that
    /// just reached their lifetime as draining.
    fn sweep_locked(&self, st: &mut State<K::Conn, R::Handle>, now: Instant, closing: &mut Closing<K::Conn>) {
        let lifetime = self.config.max_lifetime_value();
        let idle = self.config.idle_timeout_value();
        let mut i = 0;
        while i < st.entries.len() {
            let entry = &mut st.entries[i];
            let reason = if !self.connector.is_alive(&entry.conn) {
                Some(CloseReason::Error)
            } else {
                if entry.draining_since.is_none()
                    && lifetime
                        .and_then(|l| after(entry.opened_at, l))
                        .is_some_and(|t| now >= t)
                {
                    entry.draining_since = Some(now);
                }
                match entry.draining_since {
                    Some(since) => (entry.in_flight == 0
                        || after(since, self.drain_grace).is_some_and(|t| now >= t))
                    .then_some(CloseReason::Lifetime),
                    None => (entry.in_flight == 0
                        && after(entry.last_active, idle).is_some_and(|t| now >= t))
                    .then_some(CloseReason::Idle),
                }
            };
            match reason {
                Some(reason) => self.retire(st, i, reason, closing),
                None => i += 1,
            }
        }
    }

    /// The earliest instant a connection needs attention.
    fn next_deadline_locked(&self, st: &State<K::Conn, R::Handle>) -> Option<Instant> {
        let lifetime = self.config.max_lifetime_value();
        let idle = self.config.idle_timeout_value();
        let mut next: Option<Instant> = None;
        let mut consider = |candidate: Option<Instant>| {
            if let Some(candidate) = candidate {
                next = Some(next.map_or(candidate, |n| n.min(candidate)));
            }
        };
        for entry in &st.entries {
            match entry.draining_since {
                Some(since) => consider(after(since, self.drain_grace)),
                None => consider(lifetime.and_then(|l| after(entry.opened_at, l))),
            }
            if entry.in_flight == 0 {
                consider(after(entry.last_active, idle));
            }
        }
        next
    }

    /// Closes the retired connections and reports each to the sink. Called
    /// with no pool lock held.
    fn close_all(&self, closing: Closing<K::Conn>) {
        for (conn, reason) in closing {
            self.connector.close(&conn);
            self.observer.closed(reason);
        }
    }

    fn scale_suppressed(st: &State<K::Conn, R::Handle>, now: Instant) -> bool {
        st.last_connect_failure
            .and_then(|t| after(t, SCALE_RETRY_BACKOFF))
            .is_some_and(|until| now < until)
    }

    /// Chooses where one caller goes. With `fresh` the caller wants a
    /// connection that has not answered a query yet (a retry after a reused
    /// connection failed): an existing one is used when there is one, a
    /// connect is waited for or started when there is room for one, and only
    /// a pool already at `max_connections` falls back to the least loaded
    /// connection.
    fn pick(&self, st: &State<K::Conn, R::Handle>, now: Instant, fresh: bool) -> Pick {
        let cap = self.config.max_in_flight_value();
        let max_connections = self.config.max_connections_value();
        let threshold = (cap / 4).max(1);
        let live = st
            .entries
            .iter()
            .filter(|e| e.draining_since.is_none())
            .count();
        let connecting = st.connecting.is_some();
        let usable = |e: &Entry<K::Conn>| e.draining_since.is_none() && e.in_flight < cap;
        let fresh_best = if fresh {
            st.entries
                .iter()
                .enumerate()
                .filter(|(_, e)| usable(e) && !e.answered)
                .min_by_key(|(_, e)| e.in_flight)
        } else {
            None
        };
        if fresh && fresh_best.is_none() && (connecting || live < max_connections) {
            return Pick::Wait { start: !connecting };
        }
        let best = fresh_best.or_else(|| {
            st.entries
                .iter()
                .enumerate()
                .filter(|(_, e)| usable(e))
                .min_by_key(|(_, e)| e.in_flight)
        });
        match best {
            Some((idx, entry)) => Pick::Use {
                idx,
                scale_up: entry.in_flight >= threshold
                    && !connecting
                    && live < max_connections
                    && !Self::scale_suppressed(st, now),
            },
            None if connecting => Pick::Wait { start: false },
            None if live < max_connections => Pick::Wait { start: true },
            None => Pick::Exhausted,
        }
    }

    /// Starts the pool's connect task and records it as the connect in
    /// progress. The supplied runtime schedules independently, with no connect
    /// already in progress.
    fn start_connect_locked(this: &Arc<Self>, st: &mut State<K::Conn, R::Handle>) {
        let epoch = st.next_epoch;
        st.next_epoch += 1;
        let tx = ConnectPublisher(Arc::new(ConnectSignal::new()));
        let handle = this.runtime.spawn_guarded(run_connect(
            Arc::downgrade(this),
            Arc::clone(&this.connector),
            epoch,
        ));
        st.connecting = Some(Connecting {
            epoch,
            tx,
            _task: handle,
        });
    }

    fn ensure_janitor_locked(this: &Arc<Self>, st: &mut State<K::Conn, R::Handle>) {
        if st.janitor.as_ref().is_some_and(|j| !j.is_finished()) {
            return;
        }
        st.janitor = Some(this.runtime.spawn_guarded(run_janitor(
            Arc::downgrade(this),
            Arc::clone(&this.wake),
            Arc::clone(&this.runtime),
        )));
        st.janitor_deadline = None;
    }

    /// Records the outcome of the connect task `epoch` and wakes its
    /// waiters.
    fn finish_connect(this: &Arc<Self>, epoch: u64, result: Result<K::Conn>) {
        let now = this.runtime.now();
        let mut stale = None;
        let mut opened = false;
        let notify = {
            let mut st = lock(&this.state);
            match st.connecting.take() {
                Some(connecting) if connecting.epoch == epoch => {
                    let outcome = match result {
                        Ok(conn) => {
                            let id = st.next_entry_id;
                            st.next_entry_id += 1;
                            st.entries.push(Entry {
                                id,
                                conn: Arc::new(conn),
                                opened_at: now,
                                last_active: now,
                                in_flight: 0,
                                answered: false,
                                timeouts: 0,
                                draining_since: None,
                            });
                            Counters::bump(&this.counters.open);
                            Counters::bump(&this.counters.opened);
                            Self::ensure_janitor_locked(this, &mut st);
                            opened = true;
                            Ok(())
                        }
                        Err(err) => {
                            st.last_connect_failure = Some(now);
                            Err(err)
                        }
                    };
                    Some((connecting.tx, outcome))
                }
                other => {
                    // Not the connect this task started (it should not
                    // happen): put the real one back and discard this result.
                    st.connecting = other;
                    stale = result.ok();
                    None
                }
            }
        };
        if let Some(conn) = stale {
            this.connector.close(&conn);
        }
        if opened {
            // A new connection can be due before the current janitor deadline.
            // Wake only after releasing the pool state lock.
            this.wake.notify();
            // After the state lock is released and before the waiters are
            // woken, so a caller that resumes sees the event already
            // delivered.
            this.observer.opened();
        }
        if let Some((tx, outcome)) = notify {
            tx.0.publish(outcome);
        }
    }
}

impl<K: Connector, R: PoolRuntime> Drop for Shared<K, R> {
    fn drop(&mut self) {
        let st = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        for entry in st.entries.drain(..) {
            self.connector.close(&entry.conn);
            self.observer.closed(PoolCloseReason::Shutdown);
        }
    }
}

/// Publishes a failure for a connect task that is dropped before it
/// reports, so waiters are never stranded and the slot is freed.
struct ConnectGuard<K: Connector, R: PoolRuntime> {
    shared: Weak<Shared<K, R>>,
    epoch: u64,
    armed: bool,
}

impl<K: Connector, R: PoolRuntime> Drop for ConnectGuard<K, R> {
    fn drop(&mut self) {
        if self.armed
            && let Some(shared) = self.shared.upgrade()
        {
            Shared::finish_connect(
                &shared,
                self.epoch,
                Err(Error::Transport(
                    "upstream connection attempt was cancelled".to_string(),
                )),
            );
        }
    }
}

async fn run_connect<K: Connector, R: PoolRuntime>(
    shared: Weak<Shared<K, R>>,
    connector: Arc<K>,
    epoch: u64,
) {
    let mut guard = ConnectGuard {
        shared: shared.clone(),
        epoch,
        armed: true,
    };
    let hooks = {
        // Not held across the connect: the pool must stay droppable while a
        // connect is in progress.
        let Some(strong) = shared.upgrade() else {
            guard.armed = false;
            return;
        };
        PoolHooks {
            unsolicited: Arc::clone(&strong.counters.unsolicited),
        }
    };
    let result = connector.connect(hooks).await;
    guard.armed = false;
    if let Some(shared) = shared.upgrade() {
        Shared::finish_connect(&shared, epoch, result);
    } else if let Ok(conn) = result {
        connector.close(&conn);
    }
}

async fn run_janitor<K: Connector, R: PoolRuntime>(
    shared: Weak<Shared<K, R>>,
    wake: Arc<ChangeSignal>,
    runtime: Arc<R>,
) {
    loop {
        // Subscribe before reading the predicate: changes during the sweep
        // or between the sweep and await are retained by this listener.
        let changed = wake.listen();
        let Some(strong) = shared.upgrade() else {
            return;
        };
        let now = runtime.now();
        let mut closing = Vec::new();
        let deadline = {
            let mut st = lock(&strong.state);
            strong.sweep_locked(&mut st, now, &mut closing);
            let next = strong.next_deadline_locked(&st);
            st.janitor_deadline = next;
            if st.entries.is_empty() {
                // Nothing left to watch; the next connect starts a new
                // janitor. Dropping the handle here only flags this task,
                // which returns right below.
                st.janitor = None;
                st.janitor_deadline = None;
                // Release the state lock first: closing reports to the sink.
                drop(st);
                strong.close_all(closing);
                return;
            }
            next
        };
        strong.close_all(closing);
        drop(strong);
        // Connections exist but none has a deadline yet (for example every
        // connection is busy and there is no maximum lifetime): stay alive and
        // sleep until a lease ends or a connection opens, so the connection
        // that becomes idle is still closed at its idle timeout.
        match deadline {
            Some(deadline) => {
                async_lattice::select! {
                    () = runtime.sleep_until(deadline) => {},
                    () = changed.wait() => {},
                }
            }
            None => changed.wait().await,
        }
    }
}
