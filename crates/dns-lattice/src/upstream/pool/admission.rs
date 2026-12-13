//! Query admission, connection leases, and their cancellation-safe release.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_lattice::runtime::{
    semaphore::{OwnedPermit, Semaphore, TryAcquireError},
    signal::ChangeSignal,
};
use dns_lattice_core::{Error, Result};
use async_lattice::runtime::timer::{Clock, timeout_at};
#[cfg(any(feature = "doh", feature = "doq", all(test, feature = "tokio-runtime")))]
use crate::executor::TokioSpawner;

use super::{
    CONSECUTIVE_TIMEOUT_LIMIT, CloseReason, ConnectSignal, Connector, Counters, Pick, PoolConfig,
    PoolObserver, PoolRuntime, PoolStats, Shared, State, after, lock,
};

/// One admitted query on one pooled connection.
///
/// Holding a lease reserves one admission permit and one slot on the
/// connection. Dropping it, including when the owning future is cancelled,
/// releases both and records the connection's activity. A lease never
/// outlives the pool it came from by more than the `Arc` it holds.
pub(crate) struct Lease<K: Connector, R: PoolRuntime> {
    shared: Arc<Shared<K, R>>,
    entry_id: u64,
    conn: Arc<K::Conn>,
    /// The connection had answered a query when the lease was granted; only
    /// the tests read it back (the stream engine asks the connection itself
    /// whether it has answered, at the time of the failure).
    #[cfg_attr(not(test), allow(dead_code))]
    reused: bool,
    // Dropped after the slot is released in `Drop::drop`.
    _permit: OwnedPermit,
}

impl<K: Connector, R: PoolRuntime> Lease<K, R> {
    /// The leased connection.
    pub(crate) fn conn(&self) -> &Arc<K::Conn> {
        &self.conn
    }

    /// Whether the connection had already answered a query when this lease
    /// was granted.
    #[cfg(test)]
    pub(crate) fn is_reused(&self) -> bool {
        self.reused
    }

    /// Records that the query completed successfully: the connection counts
    /// as having answered, and its consecutive-timeout streak ends.
    pub(crate) fn complete(self) {
        let mut st = lock(&self.shared.state);
        if let Some(entry) = st.entries.iter_mut().find(|e| e.id == self.entry_id) {
            entry.answered = true;
            entry.timeouts = 0;
        }
    }

    /// Records that the query hit its deadline on this connection. Returns
    /// whether that was the last straw: after three consecutive expiries
    /// without a success the connection is retired as half-open.
    pub(crate) fn note_timeout(&self) -> bool {
        let mut closing = Vec::new();
        let dead = {
            let mut st = lock(&self.shared.state);
            match st.entries.iter().position(|e| e.id == self.entry_id) {
                Some(idx) => {
                    st.entries[idx].timeouts += 1;
                    let dead = st.entries[idx].timeouts >= CONSECUTIVE_TIMEOUT_LIMIT;
                    if dead {
                        self.shared
                            .retire(&mut st, idx, CloseReason::Error, &mut closing);
                    }
                    dead
                }
                None => false,
            }
        };
        self.shared.close_all(closing);
        dead
    }

    /// Retires the connection because it failed. It takes no new leases from
    /// now on; leases already on it keep their `Arc` until they end.
    pub(crate) fn mark_dead(&self) {
        let mut closing = Vec::new();
        {
            let mut st = lock(&self.shared.state);
            if let Some(idx) = st.entries.iter().position(|e| e.id == self.entry_id) {
                self.shared
                    .retire(&mut st, idx, CloseReason::Error, &mut closing);
            }
        }
        self.shared.close_all(closing);
    }
}

impl<K: Connector, R: PoolRuntime> Drop for Lease<K, R> {
    fn drop(&mut self) {
        let shared = &self.shared;
        let now = shared.runtime.now();
        let mut closing = Vec::new();
        let mut wake = false;
        {
            let mut st = lock(&shared.state);
            if let Some(idx) = st.entries.iter().position(|e| e.id == self.entry_id) {
                let entry = &mut st.entries[idx];
                entry.in_flight = entry.in_flight.saturating_sub(1);
                entry.last_active = now;
                if entry.in_flight == 0 {
                    if entry.draining_since.is_some() {
                        shared.retire(&mut st, idx, CloseReason::Lifetime, &mut closing);
                    } else {
                        let candidate = after(now, shared.config.idle_timeout_value());
                        wake = match (candidate, st.janitor_deadline) {
                            (Some(c), Some(d)) => c < d,
                            (Some(_), None) => true,
                            (None, _) => false,
                        };
                    }
                }
            }
            Counters::drop_one(&shared.counters.in_flight);
        }
        shared.close_all(closing);
        if wake {
            shared.wake.notify();
        }
    }
}

/// A connection pool for one upstream, generic over how connections are
/// opened ([`Connector`]).
///
/// The pool is the owner of every task and connection it creates; dropping it
/// aborts the tasks and closes the connections. Methods that may start a
/// task use the supplied runtime.
pub(crate) struct RuntimePool<K: Connector, R: PoolRuntime> {
    pub(super) shared: Arc<Shared<K, R>>,
}

#[cfg(any(feature = "doh", feature = "doq", all(test, feature = "tokio-runtime")))]
impl<K: Connector> RuntimePool<K, TokioSpawner> {
    /// Creates a pool.
    ///
    /// `drain_grace` is how long a connection past its maximum lifetime may
    /// keep serving its in-flight queries before it is closed regardless; a
    /// transport passes its read timeout. No task is started and no
    /// connection opened until the first [`RuntimePool::acquire`].
    pub(crate) fn new(
        config: PoolConfig,
        connector: Arc<K>,
        drain_grace: Duration,
        transport: &'static str,
        server: &str,
    ) -> Self {
        Self::with_runtime(
            config,
            connector,
            drain_grace,
            transport,
            server,
            Arc::new(TokioSpawner),
        )
    }
}

impl<K: Connector, R: PoolRuntime> RuntimePool<K, R> {
    /// Creates a pool with an explicit scheduler and clock.
    pub(crate) fn with_runtime(
        config: PoolConfig,
        connector: Arc<K>,
        drain_grace: Duration,
        transport: &'static str,
        server: &str,
        runtime: Arc<R>,
    ) -> Self {
        let observer = PoolObserver::new(&config, transport, server);
        let admission = Semaphore::new(config.capacity());
        // A grace longer than the lifetime would let several draining
        // generations pile up, so cap it.
        let drain_grace = config
            .max_lifetime_value()
            .map_or(drain_grace, |lifetime| drain_grace.min(lifetime));
        RuntimePool {
            shared: Arc::new(Shared {
                config,
                observer,
                drain_grace,
                connector,
                runtime,
                admission,
                state: Mutex::new(State {
                    entries: Vec::new(),
                    next_entry_id: 0,
                    next_epoch: 0,
                    connecting: None,
                    last_connect_failure: None,
                    janitor: None,
                    janitor_deadline: None,
                }),
                counters: Counters::default(),
                wake: Arc::new(ChangeSignal::new()),
            }),
        }
    }

    /// A snapshot of the pool's counters.
    pub(crate) fn stats(&self) -> PoolStats {
        self.shared.counters.snapshot()
    }

    /// Counts one query resent on a fresh connection and reports it.
    pub(crate) fn record_retry(&self) {
        Counters::bump(&self.shared.counters.retries);
        self.shared.observer.retried();
    }

    /// Retires idle, rotated and dead connections now, without waiting for
    /// the janitor.
    pub(crate) fn sweep(&self) {
        let now = self.shared.runtime.now();
        let mut closing = Vec::new();
        {
            let mut st = lock(&self.shared.state);
            self.shared.sweep_locked(&mut st, now, &mut closing);
        }
        self.shared.close_all(closing);
    }

    /// Admits one query and places it on a connection, opening one if
    /// needed, giving up with [`Error::Timeout`] at `deadline`.
    ///
    /// Cancel-safe: dropping the future at any `.await` releases everything
    /// it holds, and a connect it started keeps running for the callers
    /// waiting on it. A connect failure is returned to every caller that was
    /// waiting for it.
    pub(crate) async fn acquire(
        &self,
        deadline: impl Into<Instant> + Send,
    ) -> Result<Lease<K, R>> {
        self.acquire_inner(deadline.into(), false).await
    }

    /// Like [`RuntimePool::acquire`], for a retry after a reused connection failed:
    /// prefers a connection that has not answered a query yet, opening one
    /// when the pool has room, so the retry does not land on another
    /// possibly stale connection.
    pub(crate) async fn acquire_fresh(
        &self,
        deadline: impl Into<Instant> + Send,
    ) -> Result<Lease<K, R>> {
        self.acquire_inner(deadline.into(), true).await
    }

    async fn acquire_inner(&self, deadline: Instant, fresh: bool) -> Result<Lease<K, R>> {
        if self.shared.runtime.now() >= deadline {
            return Err(Error::Timeout);
        }
        let shared = &self.shared;
        let mut queued = false;
        let permit = match shared.admission.try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => {
                queued = true;
                Counters::bump(&shared.counters.queued);
                match timeout_at(
                    shared.runtime.as_ref(),
                    deadline,
                    shared.admission.acquire_owned(),
                )
                    .await
                    .into_result()
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => return Err(pool_closed()),
                    Err(_) => return Err(Error::Timeout),
                }
            }
            Err(TryAcquireError::Closed) => return Err(pool_closed()),
        };
        let mut permit = Some(permit);
        loop {
            let now = shared.runtime.now();
            if now >= deadline {
                return Err(Error::Timeout);
            }
            let mut closing = Vec::new();
            let step = {
                let mut st = lock(&shared.state);
                shared.sweep_locked(&mut st, now, &mut closing);
                match shared.pick(&st, now, fresh) {
                    Pick::Use { idx, scale_up } => {
                        if scale_up {
                            Shared::start_connect_locked(shared, &mut st);
                        }
                        let entry = &mut st.entries[idx];
                        entry.in_flight += 1;
                        let reused = entry.answered;
                        Counters::bump(&shared.counters.in_flight);
                        Counters::bump(&shared.counters.queries);
                        if reused {
                            Counters::bump(&shared.counters.reused_queries);
                        }
                        Ok(Lease {
                            shared: Arc::clone(shared),
                            entry_id: entry.id,
                            conn: Arc::clone(&entry.conn),
                            reused,
                            _permit: permit
                                .take()
                                .expect("the admission permit is held until the lease is built"),
                        })
                    }
                    Pick::Wait { start } => {
                        if start {
                            Shared::start_connect_locked(shared, &mut st);
                        }
                        match st.connecting.as_ref() {
                            Some(connecting) => Err(Some(Arc::clone(&connecting.tx.0))),
                            None => Err(None),
                        }
                    }
                    Pick::Exhausted => Err(None),
                }
            };
            shared.close_all(closing);
            match step {
                Ok(lease) if shared.runtime.now() < deadline => return Ok(lease),
                Ok(_) => return Err(Error::Timeout),
                Err(Some(rx)) => {
                    if !queued {
                        queued = true;
                        Counters::bump(&shared.counters.queued);
                    }
                    wait_connect(shared.runtime.as_ref(), rx, deadline).await?;
                }
                Err(None) => return Err(pool_closed()),
            }
        }
    }
}

fn pool_closed() -> Error {
    Error::Transport("upstream connection pool has no capacity".to_string())
}

async fn wait_connect(clock: &impl Clock, signal: Arc<ConnectSignal>, deadline: Instant) -> Result<()> {
    match timeout_at(clock, deadline, signal.wait())
        .await
        .into_result()
    {
        Err(_) => Err(Error::Timeout),
        Ok(outcome) => outcome,
    }
}
