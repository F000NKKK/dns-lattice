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
//! 2. Registration reserves a wire ID under the connection's lock: the
//!    connection picks a wire id that no pending or cancelled query uses,
//!    records the caller's waiter under it, then queues the complete frame for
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
//!   after more than 16 unsolicited frames in a row: the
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
use std::sync::Arc;
use std::time::Duration;

use async_lattice::{
    io as lattice_io,
    runtime::fifo,
};
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, Opcode};
use tokio::io::{AsyncRead, AsyncWrite};
use crate::executor::legacy_timer::{Instant, timeout, timeout_at};

use super::pool::{AbortOnDrop, Connector, Pool, PoolConfig, PoolHooks, PoolStats};
use super::multiplex::{ConnShared, Connection, Failure, Submitted, run_reader};
#[cfg(test)]
use super::multiplex::set_wire_id;
use super::{IdCheck, encode_frame, validate_response};

mod io_adapter;
use io_adapter::{Reader, Writer};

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

/// A pooled connection using the legacy scheduler and the shared engine.
pub(crate) struct StreamConn {
    core: Connection,
    reader: AbortOnDrop,
    writer: AbortOnDrop,
}

impl StreamConn {
    fn spawn<S>(stream: S, hooks: PoolHooks, max_in_flight: usize, read_timeout: Duration) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (read_half, write_half) = tokio::io::split(stream);
        let (core, queue) = Connection::new(max_in_flight, read_timeout);
        let reader = AbortOnDrop::spawn(run_reader(
            Reader(read_half),
            Arc::clone(&core.shared),
            move || hooks.record_unsolicited(),
        ));
        let writer = AbortOnDrop::spawn(run_writer(
            Writer(write_half),
            queue,
            Arc::clone(&core.shared),
            read_timeout,
        ));
        Self { core, reader, writer }
    }

    fn shutdown(&self) {
        self.core.shutdown();
        self.reader.abort();
        self.writer.abort();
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
        !conn.core.shared.is_dead()
    }

    fn close(&self, conn: &StreamConn) {
        conn.shutdown();
    }

    fn peer_closed(&self, conn: &StreamConn) -> bool {
        conn.core.shared.peer_closed()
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
            if failure.connection_level || conn.core.shared.is_dead() {
                lease.mark_dead();
            }
            AttemptError {
                retry: failure.connection_level
                    && conn.core.has_answered()
                    && matches!(query.header.opcode, Opcode::Query),
                error: failure.error,
            }
        };
        let Submitted { rx, mut guard } = match conn.core.submit(frame, || Instant::now().into_std()) {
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
