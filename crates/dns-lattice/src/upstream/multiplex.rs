//! Runtime-neutral state, cancellation and response dispatch for a pipelined DNS stream.

#![deny(clippy::await_holding_lock)]

use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use async_lattice::{
    io as lattice_io,
    runtime::{completion::Completion, fifo, oneshot},
};
use dns_lattice_core::Error;
use dns_lattice_model::Message;

use super::pending_table::{PendingTable, Taken};

mod writer;
pub(super) use writer::run_writer;

/// The most bytes one length-prefixed frame can occupy: the 2-byte prefix and
/// a 65 535-byte message.
const MAX_FRAME_LEN: usize = 2 + u16::MAX as usize;
/// The first read buffer size; it grows up to [`MAX_FRAME_LEN`] only when a
/// frame needs it.
const INITIAL_READ_BUFFER: usize = 2048;
/// Unsolicited frames in a row a connection tolerates before it is closed.
const UNSOLICITED_LIMIT: u32 = 16;
/// Why a query on a connection failed, and whether the connection did.
#[derive(Debug, Clone)]
pub(super) struct Failure {
    pub(super) error: Error,
    /// The connection itself is gone (closed, reset, unwritable), so a
    /// different connection may succeed. Not set for timeouts, validation
    /// mismatches and undecodable answers.
    pub(super) connection_level: bool,
}

impl Failure {
    pub(super) fn closed(reason: impl Into<String>) -> Self {
        Failure {
            error: Error::Transport(reason.into()),
            connection_level: true,
        }
    }

    pub(super) fn terminal(error: Error) -> Self {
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
pub(super) struct ConnShared {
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
    pub(super) fn peer_closed(&self) -> bool {
        self.peer_closed.load(Ordering::Acquire)
    }

    /// Ends the connection: no new query is accepted, the tasks stop, and
    /// every waiter receives `failure`. Only the first call has an effect.
    pub(super) fn fail(&self, failure: &Failure) {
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

    pub(super) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    pub(super) async fn wait_closed(&self) {
        if !self.is_dead() {
            self.closed.wait().await;
        }
    }
}

/// A registered query: its answer channel and the guard that cancels it.
pub(super) struct Submitted<C: Fn() -> Instant> {
    pub(super) rx: oneshot::Receiver<std::result::Result<Message, Failure>>,
    pub(super) guard: PendingGuard<C>,
}

/// Turns a query that is abandoned before its answer arrives into an orphan,
/// so its wire id stays reserved and a late answer cannot reach a newer query.
pub(super) struct PendingGuard<C: Fn() -> Instant> {
    shared: Arc<ConnShared>,
    id: u16,
    serial: u64,
    armed: bool,
    now: C,
}

impl<C: Fn() -> Instant> PendingGuard<C> {
    /// The waiter is gone (answered or failed): nothing left to cancel.
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<C: Fn() -> Instant> Drop for PendingGuard<C> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let now = (self.now)();
        let mut st = lock(&self.shared.state);
        let serial = self.serial;
        let orphaned = st
            .table
            .orphan_if(self.id, now, |w| w.serial == serial);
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

pub(super) fn set_wire_id(frame: &mut [u8], id: u16) {
    // All frames come from the shared encoder and contain a DNS header.
    frame[2..4].copy_from_slice(&id.to_be_bytes());
}

/// Owns the request registry and the sending end of the writer queue.
/// Scheduling and the physical stream are supplied by the transport.
pub(super) struct Connection {
    pub(super) shared: Arc<ConnShared>,
    frames: fifo::Sender<Vec<u8>>,
}

impl Connection {
    pub(super) fn new(
        max_in_flight: usize,
        read_timeout: Duration,
    ) -> (Self, fifo::Receiver<Vec<u8>>) {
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
        (Self { shared, frames }, queue)
    }

    /// Registers a query and queues its frame, synchronously.
    pub(super) fn submit<C: Fn() -> Instant>(
        &self,
        mut frame: Vec<u8>,
        now: C,
    ) -> Result<Submitted<C>, Failure> {
        let shared = &self.shared;
        let (tx, rx) = oneshot::channel();
        let serial = shared.next_serial.fetch_add(1, Ordering::Relaxed);
        let registered_at = now();
        let mut st = lock(&shared.state);
        if st.closed {
            return Err(Failure::closed("upstream connection is closed"));
        }
        let id = match st.table.register(Waiter { serial, tx }, registered_at) {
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
                now,
            },
        })
    }

    pub(super) fn has_answered(&self) -> bool {
        self.shared.answered.load(Ordering::Acquire)
    }

    pub(super) fn shutdown(&self) {
        self.shared
            .fail(&Failure::closed("upstream connection was closed"));
    }
}

/// Tells one frame what to do. Returns `false` when the connection ended.
fn dispatch(shared: &ConnShared, unsolicited: &impl Fn(), frame: &[u8]) -> bool {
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
                    unsolicited();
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
            unsolicited();
            true
        }
    }
}

pub(super) async fn run_reader<R: lattice_io::AsyncRead>(
    mut read: R,
    shared: Arc<ConnShared>,
    unsolicited: impl Fn() + Send,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(INITIAL_READ_BUFFER);
    loop {
        if !super::framing::visit_frames(&mut buf, |frame| dispatch(&shared, &unsolicited, frame)) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};

    #[test]
    fn closing_a_stream_wakes_all_live_listeners_without_tokio() {
        use std::task::{Context, Poll, Waker};

        let shared = ConnShared {
            state: Mutex::new(ConnState {
                table: PendingTable::new(1, Duration::from_secs(1)),
                closed: false,
                slack: 0,
                slack_cap: 0,
            }),
            dead: AtomicBool::new(false),
            peer_closed: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            next_serial: AtomicU64::new(0),
            closed: Completion::new(),
        };
        let mut first = Box::pin(shared.wait_closed());
        let mut cancelled = Box::pin(shared.wait_closed());
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));
        assert!(matches!(
            cancelled.as_mut().poll(&mut context),
            Poll::Pending
        ));
        drop(cancelled);
        shared.fail(&Failure::closed("test"));
        async_io::block_on(first);
        async_io::block_on(shared.wait_closed());
    }

    #[test]
    fn stream_failure_delivers_pending_query_without_tokio() {
        use std::task::{Context, Poll, Waker};

        let (tx, rx) = oneshot::channel();
        let mut table = PendingTable::new(1, Duration::from_secs(1));
        assert!(
            table
                .register(Waiter { serial: 0, tx }, Instant::now())
                .is_ok()
        );
        let shared = ConnShared {
            state: Mutex::new(ConnState {
                table,
                closed: false,
                slack: 0,
                slack_cap: 0,
            }),
            dead: AtomicBool::new(false),
            peer_closed: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            next_serial: AtomicU64::new(0),
            closed: Completion::new(),
        };
        let mut rx = Box::pin(rx);
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(rx.as_mut().poll(&mut context), Poll::Pending));
        shared.fail(&Failure::closed("connection lost"));
        assert!(
            matches!(async_io::block_on(rx), Ok(Err(Failure { error: Error::Transport(message), connection_level: true })) if message == "connection lost")
        );
    }

    #[test]
    fn cancelled_waiter_wakes_its_receiver_outside_connection_lock() {
        use std::sync::Weak;
        use std::task::{Context, Poll, Wake, Waker};

        struct LockProbe {
            shared: Weak<ConnShared>,
            unlocked: AtomicBool,
        }
        impl Wake for LockProbe {
            fn wake(self: Arc<Self>) {
                let shared = self.shared.upgrade().unwrap();
                self.unlocked
                    .store(shared.state.try_lock().is_ok(), Ordering::Release);
            }
        }

        let (tx, rx) = oneshot::channel();
        let mut table = PendingTable::with_start(1, Duration::from_secs(5), 0);
        let id = table
            .register(Waiter { serial: 0, tx }, Instant::now())
            .ok()
            .unwrap();
        let shared = Arc::new(ConnShared {
            state: Mutex::new(ConnState {
                table,
                closed: false,
                slack: 0,
                slack_cap: 1,
            }),
            dead: AtomicBool::new(false),
            peer_closed: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            next_serial: AtomicU64::new(1),
            closed: Completion::new(),
        });
        let probe = Arc::new(LockProbe {
            shared: Arc::downgrade(&shared),
            unlocked: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut rx = std::pin::pin!(rx);
        assert!(matches!(
            rx.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Pending
        ));

        drop(PendingGuard {
            shared: Arc::clone(&shared),
            id,
            serial: 0,
            armed: true,
            now: Instant::now,
        });

        assert!(probe.unlocked.load(Ordering::Acquire));
        assert!(matches!(
            rx.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(_))
        ));
        assert_eq!(lock(&shared.state).slack, 1);
    }

    #[test]
    fn reader_routes_reordered_frames_without_tokio() {
        struct ScriptedReader {
            bytes: Vec<u8>,
            offset: usize,
        }

        impl lattice_io::AsyncRead for ScriptedReader {
            async fn read_append(&mut self, buffer: &mut Vec<u8>) -> std::io::Result<usize> {
                let count = (self.bytes.len() - self.offset)
                    .min(buffer.capacity() - buffer.len())
                    .min(3);
                buffer.extend_from_slice(&self.bytes[self.offset..self.offset + count]);
                self.offset += count;
                Ok(count)
            }
        }

        fn query(name: &str) -> Message {
            Message {
                header: Header {
                    id: 11,
                    qr: false,
                    opcode: Opcode::Query,
                    authoritative: false,
                    truncated: false,
                    recursion_desired: true,
                    recursion_available: false,
                    authenticated_data: false,
                    checking_disabled: false,
                    rcode: Rcode::NoError,
                },
                questions: vec![Question {
                    name: Name::from_ascii(name).unwrap(),
                    qtype: RecordType::A,
                    qclass: Class::In,
                }],
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
            }
        }

        let (conn, mut queue) = Connection::new(2, Duration::from_secs(5));
        let first = query("first.example");
        let second = query("second.example");
        let Submitted {
            rx: a,
            guard: mut a_guard,
        } = conn
            .submit(super::super::encode_frame(&first).unwrap(), Instant::now)
            .expect("first submit failed");
        let Submitted {
            rx: b,
            guard: mut b_guard,
        } = conn
            .submit(super::super::encode_frame(&second).unwrap(), Instant::now)
            .expect("second submit failed");
        let a_wire = queue.try_recv().unwrap();
        let b_wire = queue.try_recv().unwrap();

        let mut bytes = Vec::new();
        for wire in [b_wire, a_wire] {
            let mut answer = Message::decode(&wire[2..]).unwrap();
            answer.header.qr = true;
            bytes.extend_from_slice(&super::super::encode_frame(&answer).unwrap());
        }
        async_io::block_on(run_reader(
            ScriptedReader { bytes, offset: 0 },
            Arc::clone(&conn.shared),
            || panic!("unexpected unsolicited frame"),
        ));
        let a = async_io::block_on(a).unwrap().unwrap();
        let b = async_io::block_on(b).unwrap().unwrap();
        a_guard.disarm();
        b_guard.disarm();
        assert_eq!(a.questions, first.questions);
        assert_eq!(b.questions, second.questions);
        assert!(conn.has_answered());
        assert!(conn.shared.is_dead());
        assert!(conn.shared.peer_closed());
        conn.shutdown();
    }
}
