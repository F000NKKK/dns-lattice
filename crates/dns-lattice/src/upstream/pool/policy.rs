//! Public pool policy, statistics, and internal observation counters.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::observability::{ObservabilitySink, PoolCloseReason, PoolEvent};

/// Default number of connections a pool opens at most.
const DEFAULT_MAX_CONNECTIONS: usize = 4;
/// Largest accepted `max_connections`.
const MAX_CONNECTIONS_LIMIT: usize = 16;
/// Default number of in-flight queries per connection.
const DEFAULT_MAX_IN_FLIGHT: usize = 64;
/// Largest accepted `max_in_flight`.
const MAX_IN_FLIGHT_LIMIT: usize = 256;
/// Default idle timeout.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
/// Smallest accepted idle timeout.
const MIN_IDLE_TIMEOUT: Duration = Duration::from_secs(1);
/// Default maximum connection lifetime.
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Smallest accepted maximum lifetime.
const MIN_MAX_LIFETIME: Duration = Duration::from_secs(1);

/// Connection-reuse policy of a transport backend.
///
/// A pool keeps up to [`max_connections`](Self::max_connections) connections
/// to one upstream and multiplexes up to
/// [`max_in_flight`](Self::max_in_flight) queries on each, so a query does not
/// pay a TCP, TLS or QUIC handshake. The policy is bounded: the memory a pool
/// can hold is at most `max_connections x max_in_flight x message size`
/// (65 535 bytes at the worst), and callers beyond that capacity queue in
/// arrival order and fail with a timeout instead of growing memory.
///
/// [`PoolConfig::new`] (the [`Default`]) enables reuse with 4 connections, 64
/// in-flight queries per connection, a 20 second idle timeout and a 10 minute
/// maximum connection lifetime. [`PoolConfig::disabled`] switches reuse off:
/// every query then opens its own connection. Numeric settings are clamped
/// into their valid range rather than rejected, so the bounds hold for any
/// input; the builder methods keep a disabled configuration disabled.
///
/// Reusing a connection means one upstream connection carries the queries of
/// many clients, so the upstream can correlate them more easily than with one
/// connection per query.
///
/// Pass a configuration to [`TcpBackend::with_pool`](super::super::TcpBackend::with_pool)
/// (and the matching `with_pool` of the other connection-reusing backends);
/// [`TcpBackend::pool_stats`](super::super::TcpBackend::pool_stats) reports the
/// resulting [`PoolStats`]. [`observability_sink`](Self::observability_sink)
/// additionally delivers a [`PoolEvent`] when a connection opens or closes and
/// when a query is resent.
#[cfg_attr(feature = "dot", doc = "")]
#[cfg_attr(
    feature = "dot",
    doc = "The DoT backend takes it through [`DotBackend::with_pool`](super::super::DotBackend::with_pool)."
)]
#[cfg_attr(feature = "doh", doc = "")]
#[cfg_attr(
    feature = "doh",
    doc = "The DoH backend takes it through [`DohBackend::with_pool`](super::super::DohBackend::with_pool)."
)]
///
/// # Example
///
/// ```
/// use std::time::Duration;
///
/// use dns_lattice::upstream::PoolConfig;
///
/// let config = PoolConfig::new()
///     .max_connections(2)
///     .max_in_flight(32)
///     .idle_timeout(Duration::from_secs(30))
///     .max_lifetime(None);
/// assert!(config.is_enabled());
/// assert!(!PoolConfig::disabled().is_enabled());
/// ```
#[derive(Clone)]
pub struct PoolConfig {
    enabled: bool,
    max_connections: usize,
    max_in_flight: usize,
    idle_timeout: Duration,
    max_lifetime: Option<Duration>,
    pub(super) sink: Option<Arc<dyn ObservabilitySink>>,
}

impl std::fmt::Debug for PoolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolConfig")
            .field("enabled", &self.enabled)
            .field("max_connections", &self.max_connections)
            .field("max_in_flight", &self.max_in_flight)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime", &self.max_lifetime)
            .field("observability_sink", &self.sink.is_some())
            .finish()
    }
}

impl Default for PoolConfig {
    fn default() -> Self {
        PoolConfig::new()
    }
}

impl PoolConfig {
    /// The default policy: reuse on, 4 connections, 64 in-flight queries per
    /// connection, a 20 second idle timeout and a 10 minute maximum lifetime.
    #[must_use]
    pub fn new() -> Self {
        PoolConfig {
            enabled: true,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_lifetime: Some(DEFAULT_MAX_LIFETIME),
            sink: None,
        }
    }

    /// A policy with connection reuse switched off: every query opens its own
    /// connection and closes it afterwards, as the backends did before
    /// connection reuse existed.
    ///
    /// The numeric settings keep their defaults and are ignored while the
    /// policy is disabled.
    #[must_use]
    pub fn disabled() -> Self {
        PoolConfig {
            enabled: false,
            ..PoolConfig::new()
        }
    }

    /// Whether connections are reused (`false` for
    /// [`PoolConfig::disabled`]).
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Sets the largest number of connections the pool keeps open to the
    /// upstream. The default is 4; the value is clamped to `1..=16`.
    ///
    /// The limit applies to connections that take new queries. A connection
    /// that reached its [`max_lifetime`](Self::max_lifetime) is replaced
    /// while it finishes its in-flight queries, so old and new connections
    /// may briefly overlap.
    #[must_use]
    pub fn max_connections(mut self, n: usize) -> Self {
        self.max_connections = n.clamp(1, MAX_CONNECTIONS_LIMIT);
        self
    }

    /// Sets the largest number of queries in flight on one connection. The
    /// default is 64; the value is clamped to `1..=256`. A value of 1 sends
    /// one query at a time per connection, for servers that do not pipeline;
    /// raise [`max_connections`](Self::max_connections) to compensate.
    ///
    /// Together with `max_connections` this bounds the pool: at most
    /// `max_connections x max_in_flight` queries are admitted at once.
    #[must_use]
    pub fn max_in_flight(mut self, n: usize) -> Self {
        self.max_in_flight = n.clamp(1, MAX_IN_FLIGHT_LIMIT);
        self
    }

    /// Sets how long a connection without any query may stay open before the
    /// pool closes it. The default is 20 seconds; shorter values are raised
    /// to 1 second.
    #[must_use]
    pub fn idle_timeout(mut self, d: Duration) -> Self {
        self.idle_timeout = d.max(MIN_IDLE_TIMEOUT);
        self
    }

    /// Sets the longest a connection is used. After this age a connection
    /// stops taking new queries and is closed once its in-flight queries end
    /// (or after a short grace period), so a new connection re-verifies the
    /// server certificate and re-resolves the upstream. The default is 10
    /// minutes; `None` keeps connections until they fail or go idle. A
    /// `Some` value shorter than 1 second is raised to 1 second.
    #[must_use]
    pub fn max_lifetime(mut self, d: Option<Duration>) -> Self {
        self.max_lifetime = d.map(|d| d.max(MIN_MAX_LIFETIME));
        self
    }

    /// Attaches a sink that receives a [`PoolEvent`] when the pool opens or
    /// closes a connection and when it resends a query on a fresh connection,
    /// through [`ObservabilitySink::record_upstream_pool`]. No sink is
    /// attached by default.
    ///
    /// A backend has no handle to the resolver's sink, so this is the only way
    /// to observe the pool; pass the same `Arc` to the resolver to receive
    /// both streams in one place. The sink is advisory: it is called outside
    /// every pool lock, a panic in it is ignored, and it cannot change what
    /// the pool does. It runs on the Tokio runtime and must not block. A
    /// [`disabled`](Self::disabled) configuration has no pool and emits
    /// nothing.
    ///
    /// # Example
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use dns_lattice::observability::{ObservabilitySink, ObserveEvent, PoolEvent};
    /// use dns_lattice::upstream::PoolConfig;
    ///
    /// struct Log;
    ///
    /// impl ObservabilitySink for Log {
    ///     fn record(&self, _event: &ObserveEvent) {}
    ///
    ///     fn record_upstream_pool(&self, event: &PoolEvent) {
    ///         println!("{event:?}");
    ///     }
    /// }
    ///
    /// let config = PoolConfig::new().observability_sink(Arc::new(Log));
    /// assert!(config.is_enabled());
    /// ```
    #[must_use]
    pub fn observability_sink(mut self, sink: Arc<dyn ObservabilitySink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// The configured `max_connections` (already clamped).
    pub(crate) fn max_connections_value(&self) -> usize {
        self.max_connections
    }

    /// The configured `max_in_flight` (already clamped).
    pub(crate) fn max_in_flight_value(&self) -> usize {
        self.max_in_flight
    }

    /// The configured idle timeout (already raised to its minimum).
    pub(crate) fn idle_timeout_value(&self) -> Duration {
        self.idle_timeout
    }

    /// The configured maximum lifetime (already raised to its minimum).
    pub(crate) fn max_lifetime_value(&self) -> Option<Duration> {
        self.max_lifetime
    }

    /// Total number of queries a pool admits at once.
    pub(crate) fn capacity(&self) -> usize {
        self.max_connections * self.max_in_flight
    }
}

/// A snapshot of one backend's connection-pool counters, returned by
/// [`TcpBackend::pool_stats`](super::super::TcpBackend::pool_stats) and the matching
/// method of the other connection-reusing backends.
///
/// The counters are read individually with relaxed atomics, so under load the
/// values are each correct but not an atomic cut across all of them. A
/// backend whose connection reuse is disabled reports all zeros.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub(crate) connections_open: u64,
    pub(crate) connections_opened: u64,
    pub(crate) closed_idle: u64,
    pub(crate) closed_lifetime: u64,
    pub(crate) closed_error: u64,
    pub(crate) in_flight: u64,
    pub(crate) queries: u64,
    pub(crate) reused_queries: u64,
    pub(crate) retries: u64,
    pub(crate) queued: u64,
    pub(crate) unsolicited: u64,
}

impl PoolStats {
    /// Connections currently open, including connections that are draining
    /// after reaching their maximum lifetime.
    #[must_use]
    pub fn connections_open(&self) -> u64 {
        self.connections_open
    }

    /// Connections opened since the backend was created.
    #[must_use]
    pub fn connections_opened(&self) -> u64 {
        self.connections_opened
    }

    /// Connections closed because they were idle for the idle timeout.
    #[must_use]
    pub fn closed_idle(&self) -> u64 {
        self.closed_idle
    }

    /// Connections closed because they reached their maximum lifetime.
    #[must_use]
    pub fn closed_lifetime(&self) -> u64 {
        self.closed_lifetime
    }

    /// Connections closed because they failed (the peer closed or reset
    /// them, an I/O error occurred, or repeated queries timed out).
    #[must_use]
    pub fn closed_error(&self) -> u64 {
        self.closed_error
    }

    /// Queries currently admitted and not yet finished.
    #[must_use]
    pub fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Queries admitted since the backend was created.
    #[must_use]
    pub fn queries(&self) -> u64 {
        self.queries
    }

    /// Queries served by a connection that had already answered one.
    #[must_use]
    pub fn reused_queries(&self) -> u64 {
        self.reused_queries
    }

    /// Queries sent again on a fresh connection after a reused connection
    /// failed.
    #[must_use]
    pub fn retries(&self) -> u64 {
        self.retries
    }

    /// Calls that had to wait for capacity (for a free slot or for a
    /// connection to be opened) before being served.
    #[must_use]
    pub fn queued(&self) -> u64 {
        self.queued
    }

    /// Frames received on a connection that matched no pending query.
    #[must_use]
    pub fn unsolicited(&self) -> u64 {
        self.unsolicited
    }
}

/// Relaxed atomic counters behind [`PoolStats`].
#[derive(Debug, Default)]
pub(super) struct Counters {
    pub(super) open: AtomicU64,
    pub(super) opened: AtomicU64,
    pub(super) closed_idle: AtomicU64,
    pub(super) closed_lifetime: AtomicU64,
    pub(super) closed_error: AtomicU64,
    pub(super) in_flight: AtomicU64,
    pub(super) queries: AtomicU64,
    pub(super) reused_queries: AtomicU64,
    pub(super) retries: AtomicU64,
    pub(super) queued: AtomicU64,
    /// Shared with the connections' reader tasks through [`PoolHooks`].
    pub(super) unsolicited: Arc<AtomicU64>,
}

/// What a connection's background tasks may report to the pool that owns it.
///
/// It holds only a counter, never the pool, so a task that keeps it alive
/// cannot keep the pool alive.
#[derive(Debug, Clone)]
pub(crate) struct PoolHooks {
    pub(super) unsolicited: Arc<AtomicU64>,
}

impl PoolHooks {
    /// Counts one frame that matched no pending query.
    pub(crate) fn record_unsolicited(&self) {
        Counters::bump(&self.unsolicited);
    }
}

/// Delivers a pool's events to the sink of its [`PoolConfig`].
///
/// Every method must be called with no pool lock held: the sink is user code.
/// A panic in the sink is caught and ignored, as the resolver does for its own
/// sink. Without a sink the event is not even built.
#[derive(Clone, Default)]
pub(crate) struct PoolObserver {
    sink: Option<Arc<dyn ObservabilitySink>>,
    transport: &'static str,
    server: Arc<str>,
}

impl std::fmt::Debug for PoolObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolObserver")
            .field("transport", &self.transport)
            .field("server", &self.server)
            .field("has_sink", &self.sink.is_some())
            .finish()
    }
}

impl PoolObserver {
    /// An observer for the pool of the `transport` backend talking to
    /// `server`, using the sink of `config` (if any).
    pub(crate) fn new(config: &PoolConfig, transport: &'static str, server: &str) -> Self {
        PoolObserver {
            sink: config.sink.clone(),
            transport,
            server: Arc::from(server),
        }
    }

    fn emit(&self, event: impl FnOnce(&'static str, String) -> PoolEvent) {
        if let Some(sink) = &self.sink {
            let event = event(self.transport, self.server.to_string());
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sink.record_upstream_pool(&event);
            }));
        }
    }

    /// Reports a connection the pool established.
    pub(crate) fn opened(&self) {
        self.emit(|transport, server| PoolEvent::ConnectionOpened { transport, server });
    }

    /// Reports a connection that ended.
    pub(crate) fn closed(&self, reason: PoolCloseReason) {
        self.emit(|transport, server| PoolEvent::ConnectionClosed {
            transport,
            server,
            reason,
        });
    }

    /// Reports a query resent on a fresh connection.
    pub(crate) fn retried(&self) {
        self.emit(|transport, server| PoolEvent::QueryRetried { transport, server });
    }
}

impl Counters {
    pub(super) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn drop_one(counter: &AtomicU64) {
        // Saturating at zero keeps a bookkeeping bug from wrapping a gauge to
        // `u64::MAX`.
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1));
    }

    pub(super) fn snapshot(&self) -> PoolStats {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        PoolStats {
            connections_open: get(&self.open),
            connections_opened: get(&self.opened),
            closed_idle: get(&self.closed_idle),
            closed_lifetime: get(&self.closed_lifetime),
            closed_error: get(&self.closed_error),
            in_flight: get(&self.in_flight),
            queries: get(&self.queries),
            reused_queries: get(&self.reused_queries),
            retries: get(&self.retries),
            queued: get(&self.queued),
            unsolicited: get(&self.unsolicited),
        }
    }
}
