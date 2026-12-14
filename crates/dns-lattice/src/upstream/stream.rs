//! The pipelined engine behind the connection-reusing stream backends
//! ([`super::TcpBackend`] and the DoT backend).
//!
//! RFC 7766 §6.2.1.1 and RFC 7858 §3.3 allow a client to send several queries
//! on one connection without waiting for the answers, and a server to answer
//! them in any order. This engine does exactly that on top of the connection
//! [pool](super::pool::RuntimePool): every pooled connection runs one reader task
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

use crate::executor::TokioSpawner;
#[cfg(test)]
use crate::executor::legacy_timer::{Instant, LegacyClock};
#[cfg(test)]
use dns_lattice_core::Error;
use dns_lattice_core::Result;
use dns_lattice_model::Message;
#[cfg(test)]
use dns_lattice_model::Opcode;
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(test)]
use super::encode_frame;
#[cfg(test)]
use super::multiplex::set_wire_id;
#[cfg(test)]
use super::multiplex::{Connection, run_writer};
use super::pool::{PoolConfig, PoolStats};
use super::{DirectStreamDriver, OpenedStream, PipelinedStreamBackend, SplitStreamProvider};

mod io_adapter;
use io_adapter::{Reader, Writer};

/// How a stream pool opens the transport of one upstream.
pub(crate) trait StreamOpen: Send + Sync + 'static {
    /// The established byte stream (plain TCP, or TLS over it).
    type Stream: AsyncRead + AsyncWrite + Send + 'static;

    /// Opens a new stream. It must bound itself with the transport's connect
    /// (and handshake) timeouts: the pool runs it in a task of its own and
    /// does not cancel it on a caller's deadline.
    fn open(&self) -> impl Future<Output = Result<Self::Stream>> + Send;
}

struct LegacyOpen<O>(O);

impl<O: StreamOpen> SplitStreamProvider for LegacyOpen<O> {
    type Reader = Reader<tokio::io::ReadHalf<O::Stream>>;
    type Writer = Writer<tokio::io::WriteHalf<O::Stream>>;

    type Driver = DirectStreamDriver;

    async fn open(&self) -> Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let (reader, writer) = tokio::io::split(self.0.open().await?);
        Ok(OpenedStream::direct(Reader(reader), Writer(writer)))
    }
}

pub(crate) struct StreamPool<O: StreamOpen>(PipelinedStreamBackend<LegacyOpen<O>, TokioSpawner>);

impl<O: StreamOpen> StreamPool<O> {
    pub(crate) fn new(
        config: PoolConfig,
        opener: O,
        read_timeout: Duration,
        call_budget: Duration,
        transport: &'static str,
        server: &str,
    ) -> Self {
        Self(
            PipelinedStreamBackend::new(
                config,
                LegacyOpen(opener),
                read_timeout,
                call_budget,
                transport,
                server,
                Arc::new(TokioSpawner),
            )
            .expect("legacy stream pool must be enabled"),
        )
    }

    pub(crate) fn stats(&self) -> PoolStats {
        self.0.stats()
    }

    pub(crate) async fn query(&self, query: &Message) -> Result<Message> {
        self.0.query(query).await
    }
}

#[cfg(test)]
mod tests;
