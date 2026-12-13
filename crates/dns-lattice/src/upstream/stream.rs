//! The pipelined engine behind the connection-reusing stream backends
//! ([`super::TcpBackend`] and the DoT backend).
//!
//! RFC 7766 §6.2.1.1 and RFC 7858 §3.3 allow a client to send several queries
//! on one connection without waiting for the answers, and a server to answer
//! them in any order. This engine does exactly that on top of the connection
//! [`Pool`](super::pool::Pool): every pooled connection runs one reader task
//! and one writer task, and many callers share it.
//!
//! # How a query travels
//!
//! 1. The caller encodes its query directly into a frame and asks the pool
//!    for a lease. Only a permitted retry encodes another frame.
//! 2. Registration is one synchronous step under the connection's lock: the
//!    connection picks a wire id that no pending or cancelled query uses,
//!    records the caller's waiter under it and queues the complete frame for
//!    the writer. The caller's own message id is never sent; it is restored on
//!    the answer. Nothing is half written by a caller, because only the
//!    writer task touches the socket, so a caller dropped at any `.await`
//!    leaves, at worst, an *orphan* (a tombstone that keeps its wire id
//!    reserved) and never a corrupt stream.
//! 3. The reader task assembles length-prefixed frames, looks the wire id up
//!    and hands the decoded message to the waiter. The caller then checks that
//!    the answer has the `QR` bit and the question it asked.
//!
//! # Failure handling
//!
//! - A frame whose id is pending but whose question does not match fails only
//!   that caller with [`Error::Transport`]; the framing is intact and the
//!   connection stays.
//! - A frame whose id matches nothing is dropped and counted. A late answer to
//!   a cancelled query is *not* unsolicited (the orphan recognises it), but one
//!   whose orphan was evicted or never existed is. The connection is closed
//!   after more than [`UNSOLICITED_LIMIT`] unsolicited frames in a row: the
//!   allowance is refilled by every frame that answers a pending query, and
//!   grows by one for every query that was cancelled or timed out (its late
//!   answer may legitimately arrive after its orphan was evicted), so a
//!   cancellation storm cannot close a healthy connection and the count is not
//!   cumulative over the connection's life.
//! - A frame that does not decode, a read or write error, or the peer closing
//!   the connection ends it: every waiter is failed and the pool stops using it.
//! - Three queries in a row that hit their deadline with no answer in between
//!   mark the connection dead (half-open detection), see the pool.
//!
//! # Retry rule
//!
//! A query is sent again, once, on a fresh connection, if and only if the
//! connection it failed on had already answered a query (so a stale pooled
//! connection is plausible), the failure is at connection level (the peer
//! closed or reset it, or a write failed), the opcode is `QUERY` and the
//! call's deadline has not passed. Timeouts, TLS errors, validation
//! mismatches and undecodable answers that identify a waiting query are never
//! retried. A frame too short to identify its query closes the connection;
//! its waiters follow the connection-level retry rule.
//!
//! # Bounds
//!
//! A connection holds at most `max_in_flight` pending and cancelled queries,
//! queues at most `max_in_flight` frames for its writer, and buffers at most
//! one frame (65 537 bytes) while reading.

#![deny(clippy::await_holding_lock)]

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_lattice::{
    io as lattice_io,
    runtime::{completion::Completion, fifo, oneshot},
};
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, Opcode};
use tokio::io::{AsyncRead, AsyncWrite};
use crate::executor::legacy_timer::{Instant, timeout, timeout_at};

use super::pool::{
    AbortOnDrop, Connector, PendingTable, Pool, PoolConfig, PoolHooks, PoolStats, Taken,
};
use super::{IdCheck, encode_frame, validate_response};

mod io_adapter;
use io_adapter::{Reader, Writer};

/// The most bytes one length-prefixed frame can occupy: the 2-byte prefix and
/// a 65 535-byte message.
const MAX_FRAME_LEN: usize = 2 + u16::MAX as usize;
/// The first read buffer size; it grows up to [`MAX_FRAME_LEN`] only when a
/// frame needs it.
const INITIAL_READ_BUFFER: usize = 2048;
/// Unsolicited frames in a row a connection tolerates before it is closed.
const UNSOLICITED_LIMIT: u32 = 16;
/// Most frames the writer coalesces into one `write_all`.
const WRITE_BATCH: usize = 64;

/// How a stream pool opens the transport of one upstream.
pub(crate) trait StreamOpen: Send + Sync + 'static {
    /// The established byte stream (plain TCP, or TLS over it).
    type Stream: AsyncRead + AsyncWrite + Send + 'static;

    /// Opens a new stream. It must bound itself with the transport's connect
    /// (and handshake) timeouts: the pool runs it in a task of its own and
    /// does not cancel it on a caller's deadline.
    fn open(&self) -> impl Future<Output = Result<Self::Stream>> + Send;
}

/// Why a query on a connection failed, and whether the connection did.
#[derive(Debug, Clone)]
struct Failure {
    error: Error,
    /// The connection itself is gone (closed, reset, unwritable), so a
    /// different connection may succeed. Not set for timeouts, validation
    /// mismatches and undecodable answers.
    connection_level: bool,
}

impl Failure {
    fn closed(reason: impl Into<String>) -> Self {
        Failure {
            error: Error::Transport(reason.into()),
            connection_level: true,
        }
    }

    fn terminal(error: Error) -> Self {
        Failure {
            error,
            connection_level: false,
        }
    }
}

/// A caller waiting for the answer to one wire id.
struct Waiter {
    /// Tells this query from a later one that was handed the same id.
    serial: u64,
    tx: oneshot::Sender<std::result::Result<Message, Failure>>,
}

struct ConnState {
    table: PendingTable<Waiter>,
    closed: bool,
    /// How many more unsolicited frames the connection tolerates.
    slack: u32,
    slack_cap: u32,
}

/// The part of a connection its tasks and callers share. It holds no task
/// handle and no reference to the pool, so there is no reference cycle.
struct ConnShared {
    state: Mutex<ConnState>,
    /// The connection can no longer carry queries.
    dead: AtomicBool,
    /// The upstream ended the connection (end of stream or reset), as opposed
    /// to a local or protocol failure. Only read to label pool events.
    peer_closed: AtomicBool,
    /// At least one query received its answer here.
    answered: AtomicBool,
    next_serial: AtomicU64,
    closed: Completion<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ConnShared {
    /// Ends the connection: no new query is accepted, the tasks stop, and
    /// every waiter receives `failure`. Only the first call has an effect.
    fn fail(&self, failure: &Failure) {
        let waiters = {
            let mut st = lock(&self.state);
            if st.closed {
                return;
            }
            st.closed = true;
            st.table.drain_pending()
        };
        self.dead.store(true, Ordering::Release);
        let _ = self.closed.complete(());
        for waiter in waiters {
            let _ = waiter.tx.send(Err(failure.clone()));
        }
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    async fn wait_closed(&self) {
        if !self.is_dead() {
            self.closed.wait().await;
        }
    }
}

/// One pooled stream connection: its shared state, the queue to its writer
/// and the two tasks (aborted when the connection is dropped).
pub(crate) struct StreamConn {
    shared: Arc<ConnShared>,
    frames: fifo::Sender<Vec<u8>>,
    reader: AbortOnDrop,
    writer: AbortOnDrop,
}

/// A registered query: its answer channel and the guard that cancels it.
struct Submitted {
    rx: oneshot::Receiver<std::result::Result<Message, Failure>>,
    guard: PendingGuard,
}

/// Turns a query that is abandoned before its answer arrives into an orphan,
/// so its wire id stays reserved and a late answer cannot reach a newer query.
struct PendingGuard {
    shared: Arc<ConnShared>,
    id: u16,
    serial: u64,
    armed: bool,
}

impl PendingGuard {
    /// The waiter is gone (answered or failed): nothing left to cancel.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut st = lock(&self.shared.state);
        let serial = self.serial;
        let orphaned = st
            .table
            .orphan_if(self.id, Instant::now(), |w| w.serial == serial);
        if orphaned.is_some() {
            // Its answer may still arrive after the orphan was evicted, so
            // the connection earns one more tolerated unsolicited frame.
            st.slack = st.slack.saturating_add(1).min(st.slack_cap);
        }
        // Dropping the answer sender may wake foreign code.
        drop(st);
        drop(orphaned);
    }
}

fn set_wire_id(frame: &mut [u8], id: u16) {
    // All frames come from the shared encoder and contain a DNS header.
    frame[2..4].copy_from_slice(&id.to_be_bytes());
}

impl StreamConn {
    /// Splits `stream` and starts the reader and writer tasks. Must run
    /// inside a Tokio runtime.
    fn spawn<S>(stream: S, hooks: PoolHooks, max_in_flight: usize, read_timeout: Duration) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (read_half, write_half) = tokio::io::split(stream);
        let (frames, queue) = fifo::bounded(max_in_flight.max(1));
        let shared = Arc::new(ConnShared {
            state: Mutex::new(ConnState {
                table: PendingTable::new(max_in_flight, read_timeout),
                closed: false,
                slack: UNSOLICITED_LIMIT,
                slack_cap: UNSOLICITED_LIMIT.saturating_add(max_in_flight as u32),
            }),
            dead: AtomicBool::new(false),
            peer_closed: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            next_serial: AtomicU64::new(0),
            closed: Completion::new(),
        });
        let reader = AbortOnDrop::spawn(run_reader(Reader(read_half), Arc::clone(&shared), hooks));
        let writer = AbortOnDrop::spawn(run_writer(
            Writer(write_half),
            queue,
            Arc::clone(&shared),
            read_timeout,
        ));
        StreamConn {
            shared,
            frames,
            reader,
            writer,
        }
    }

    /// Registers a query and queues its frame, synchronously.
    fn submit(&self, mut frame: Vec<u8>) -> std::result::Result<Submitted, Failure> {
        let shared = &self.shared;
        let (tx, rx) = oneshot::channel();
        let serial = shared.next_serial.fetch_add(1, Ordering::Relaxed);
        let mut st = lock(&shared.state);
        if st.closed {
            return Err(Failure::closed("upstream connection is closed"));
        }
        let id = match st.table.register(Waiter { serial, tx }, Instant::now()) {
            Ok(id) => id,
            Err(waiter) => {
                drop(st);
                drop(waiter);
                return Err(Failure::terminal(Error::Transport(
                    "upstream connection has no free query slot".to_string(),
                )));
            }
        };
        // Sending can wake the writer. Do not invoke that waker while
        // holding the pending-table mutex. A concurrent close drains this
        // registered waiter, and the writer prioritizes its close signal.
        drop(st);
        set_wire_id(&mut frame, id);
        if self.frames.try_send(frame).is_err() {
            // Fail the whole connection, including the registered waiter.
            // No ID-specific removal that could affect a newer registration.
            let failure = Failure::closed("upstream connection cannot take more writes");
            shared.fail(&failure);
            return Err(failure);
        }
        Ok(Submitted {
            rx,
            guard: PendingGuard {
                shared: Arc::clone(shared),
                id,
                serial,
                armed: true,
            },
        })
    }

    /// Whether the connection has delivered at least one answer.
    fn has_answered(&self) -> bool {
        self.shared.answered.load(Ordering::Acquire)
    }

    /// Ends the connection and its tasks, failing every waiter.
    fn shutdown(&self) {
        self.shared
            .fail(&Failure::closed("upstream connection was closed"));
        self.reader.abort();
        self.writer.abort();
    }
}

/// Tells one frame what to do. Returns `false` when the connection ended.
fn dispatch(shared: &ConnShared, hooks: &PoolHooks, frame: &[u8]) -> bool {
    let taken = {
        let mut st = lock(&shared.state);
        let Some(taken) = st.table.take_response(frame) else {
            // A short frame cannot identify the query that caused it.
            drop(st);
            shared.fail(&Failure::closed("upstream sent an undecodable response"));
            return false;
        };
        match &taken {
            Taken::Pending(_) => st.slack = st.slack.max(UNSOLICITED_LIMIT),
            Taken::Orphaned => {}
            Taken::Unknown => {
                if st.slack == 0 {
                    drop(st);
                    hooks.record_unsolicited();
                    shared.fail(&Failure::closed(
                        "upstream sent too many unsolicited responses",
                    ));
                    return false;
                }
                st.slack -= 1;
            }
        }
        taken
    };
    match taken {
        Taken::Pending(waiter) => match super::decode_upstream_response(frame) {
            Ok(message) => {
                shared.answered.store(true, Ordering::Release);
                let _ = waiter.tx.send(Ok(message));
                true
            }
            Err(err) => {
                // The peer sends garbage: do not trust the rest of the
                // stream. Only the query this frame answered receives the
                // transport error; the other queries on the connection were
                // healthy and see a lost connection, which the retry rule
                // and failover treat as retryable.
                let _ = waiter.tx.send(Err(Failure::terminal(err)));
                shared.fail(&Failure::closed("upstream sent an undecodable response"));
                false
            }
        },
        Taken::Orphaned => true,
        Taken::Unknown => {
            hooks.record_unsolicited();
            true
        }
    }
}

async fn run_reader<R: lattice_io::AsyncRead>(mut read: R, shared: Arc<ConnShared>, hooks: PoolHooks) {
    let mut buf: Vec<u8> = Vec::with_capacity(INITIAL_READ_BUFFER);
    loop {
        if !super::framing::visit_frames(&mut buf, |frame| dispatch(&shared, &hooks, frame)) {
            return;
        }
        if buf.len() == buf.capacity() {
            // A complete frame never stays buffered, so a full buffer holds
            // part of one frame that is shorter than `MAX_FRAME_LEN`.
            let target = (buf.capacity() * 2).clamp(INITIAL_READ_BUFFER, MAX_FRAME_LEN);
            buf.reserve_exact(target.saturating_sub(buf.len()).max(1));
        }
        let read_some = async_lattice::select! {
            () = shared.wait_closed() => return,
            result = read.read_append(&mut buf) => result,
        };
        match read_some {
            Ok(0) => {
                let reason = if buf.is_empty() {
                    "upstream closed the connection"
                } else {
                    "upstream closed the connection in the middle of a response"
                };
                shared.peer_closed.store(true, Ordering::Release);
                shared.fail(&Failure::closed(reason));
                return;
            }
            Ok(_) => {}
            Err(err) => {
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) {
                    shared.peer_closed.store(true, Ordering::Release);
                }
                shared.fail(&Failure::closed(err.to_string()));
                return;
            }
        }
    }
}

async fn run_writer<W: lattice_io::AsyncWrite>(
    mut write: W,
    mut queue: fifo::Receiver<Vec<u8>>,
    shared: Arc<ConnShared>,
    write_timeout: Duration,
) {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let received = async_lattice::select! {
            () = shared.wait_closed() => return,
            frame = queue.recv() => frame,
        };
        let Some(first) = received else { return };
        // The common one-frame case writes directly from the owned frame.
        // For a burst, coalesce into the reusable buffer without allocating
        // a separate list of frame owners.
        let bytes = if let Ok(second) = queue.try_recv() {
            out.clear();
            out.extend_from_slice(&first);
            out.extend_from_slice(&second);
            for _ in 2..WRITE_BATCH {
                let Ok(frame) = queue.try_recv() else { break };
                out.extend_from_slice(&frame);
            }
            out.as_slice()
        } else {
            first.as_slice()
        };
        let written = timeout(write_timeout, async {
            lattice_io::write_all(&mut write, bytes).await?;
            write.flush().await
        })
        .await;
        match written {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                shared.fail(&Failure::closed(err.to_string()));
                return;
            }
            Err(_) => {
                shared.fail(&Failure::terminal(Error::Timeout));
                return;
            }
        }
    }
}

/// Opens stream connections for the pool and describes how to probe and close
/// them.
pub(crate) struct StreamConnector<O: StreamOpen> {
    opener: O,
    max_in_flight: usize,
    read_timeout: Duration,
}

impl<O: StreamOpen> Connector for StreamConnector<O> {
    type Conn = StreamConn;

    async fn connect(&self, hooks: PoolHooks) -> Result<StreamConn> {
        let stream = self.opener.open().await?;
        Ok(StreamConn::spawn(
            stream,
            hooks,
            self.max_in_flight,
            self.read_timeout,
        ))
    }

    fn is_alive(&self, conn: &StreamConn) -> bool {
        !conn.shared.is_dead()
    }

    fn close(&self, conn: &StreamConn) {
        conn.shutdown();
    }

    fn peer_closed(&self, conn: &StreamConn) -> bool {
        conn.shared.peer_closed.load(Ordering::Acquire)
    }
}

/// A failed attempt and whether the retry rule allows another one.
struct AttemptError {
    error: Error,
    retry: bool,
}

impl AttemptError {
    fn final_(error: Error) -> Self {
        AttemptError {
            error,
            retry: false,
        }
    }
}

/// The pooled, pipelined client of one stream upstream.
pub(crate) struct StreamPool<O: StreamOpen> {
    pool: Pool<StreamConnector<O>>,
    /// How long a query waits for its answer, and how long a write may take.
    read_timeout: Duration,
    /// The longest one call may take in total, retry included.
    call_budget: Duration,
}

impl<O: StreamOpen> StreamPool<O> {
    /// Creates the pool. No task is started and no connection opened until
    /// the first query. `call_budget` is the longest one call may take.
    pub(crate) fn new(
        config: PoolConfig,
        opener: O,
        read_timeout: Duration,
        call_budget: Duration,
        transport: &'static str,
        server: &str,
    ) -> Self {
        let connector = Arc::new(StreamConnector {
            opener,
            max_in_flight: config.max_in_flight_value(),
            read_timeout,
        });
        StreamPool {
            pool: Pool::new(config, connector, read_timeout, transport, server),
            read_timeout,
            call_budget,
        }
    }

    /// The pool's counters, after retiring connections that have died.
    pub(crate) fn stats(&self) -> PoolStats {
        self.pool.sweep();
        self.pool.stats()
    }

    /// Sends `query` on a pooled connection and returns the answer, with the
    /// caller's message id restored.
    pub(crate) async fn query(&self, query: &Message) -> Result<Message> {
        let mut frame = encode_frame(query)?;
        let now = Instant::now();
        let deadline = now
            .checked_add(self.call_budget)
            .unwrap_or_else(|| now + Duration::from_secs(60 * 60 * 24 * 365));
        let mut fresh = false;
        loop {
            match self.attempt(frame, query, deadline, fresh).await {
                Ok(answer) => return Ok(answer),
                Err(failed) => {
                    if failed.retry && !fresh && Instant::now() < deadline {
                        self.pool.record_retry();
                        fresh = true;
                        frame = encode_frame(query)?;
                        continue;
                    }
                    return Err(failed.error);
                }
            }
        }
    }

    async fn attempt(
        &self,
        frame: Vec<u8>,
        query: &Message,
        deadline: Instant,
        fresh: bool,
    ) -> std::result::Result<Message, AttemptError> {
        let lease = if fresh {
            self.pool.acquire_fresh(deadline).await
        } else {
            self.pool.acquire(deadline).await
        }
        .map_err(AttemptError::final_)?;
        // The lease owns the connection throughout this attempt.
        let conn = lease.conn();
        // A connection failure is retried only when it plausibly is a stale
        // pooled connection and the query is safe to send again.
        let connection_failed = |failure: Failure| {
            if failure.connection_level || conn.shared.is_dead() {
                lease.mark_dead();
            }
            AttemptError {
                retry: failure.connection_level
                    && conn.has_answered()
                    && matches!(query.header.opcode, Opcode::Query),
                error: failure.error,
            }
        };
        let Submitted { rx, mut guard } = match conn.submit(frame) {
            Ok(submitted) => submitted,
            Err(failure) => return Err(connection_failed(failure)),
        };
        let wait_until = Instant::now()
            .checked_add(self.read_timeout)
            .map_or(deadline, |t| t.min(deadline));
        match timeout_at(wait_until, rx).await {
            Err(_) => {
                // Dropping the guard orphans the slot: a late answer is
                // recognised and dropped.
                drop(guard);
                lease.note_timeout();
                Err(AttemptError::final_(Error::Timeout))
            }
            Ok(Err(_)) => {
                guard.disarm();
                Err(connection_failed(Failure::closed(
                    "upstream connection was closed",
                )))
            }
            Ok(Ok(Err(failure))) => {
                guard.disarm();
                Err(connection_failed(failure))
            }
            Ok(Ok(Ok(mut answer))) => {
                guard.disarm();
                // The wire id matched; the question and QR bit are checked
                // against the caller's query.
                validate_response(query, &answer, IdCheck::Ignore).map_err(AttemptError::final_)?;
                answer.header.id = query.header.id;
                lease.complete();
                Ok(answer)
            }
        }
    }
}

#[cfg(test)]
mod tests;
