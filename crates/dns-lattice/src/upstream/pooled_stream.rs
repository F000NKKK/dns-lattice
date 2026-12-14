//! Executor-independent pipelined stream upstream.

use std::{
    future::{Future, Ready},
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use async_lattice::{
    executor::{TaskGuard, TaskSpawner},
    io::{AsyncRead, AsyncWrite},
    runtime::timer::{Clock, timeout_at},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, Opcode};

use super::{
    IdCheck, UpstreamBackend, encode_frame,
    multiplex::{Connection, Failure, Submitted, run_reader, run_writer},
    pool::{Connector, PoolConfig, PoolHooks, PoolStats, RuntimePool},
    validate_stream_response,
};

/// Explicit runtime for a pipelined stream backend. Its task handles may
/// be shared by connection owners and must outlive independently scheduled work.
pub trait StreamRuntime: Clock + TaskSpawner<Handle: Sync + 'static> + 'static {}

impl<R: Clock + TaskSpawner<Handle: Sync + 'static> + 'static> StreamRuntime for R {}

/// No protocol driver is needed for directly usable stream halves.
pub type DirectStreamDriver = Ready<io::Result<()>>;

/// An opened stream with an optional explicitly owned protocol driver.
/// The pool schedules the driver concurrently with the two I/O halves.
pub struct OpenedStream<R, W, D> {
    /// Concrete reader.
    pub reader: R,
    /// Concrete writer.
    pub writer: W,
    /// Optional protocol driver, transferred to the connection owner.
    pub driver: Option<D>,
}

impl<R, W> OpenedStream<R, W, DirectStreamDriver> {
    /// Constructs a stream that requires no additional task.
    pub fn direct(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            driver: None,
        }
    }
}

/// Opens independently usable read and write halves of a byte stream.
///
/// Implementations must bound connection establishment, including any TLS
/// handshake, and support concurrent nonblocking reading and writing.
pub trait SplitStreamProvider: Send + Sync + 'static {
    /// Read half of an established connection.
    type Reader: AsyncRead + 'static;
    /// Write half of an established connection.
    type Writer: AsyncWrite + 'static;

    /// Optional protocol driver future, e.g. for full-duplex TLS.
    type Driver: Future<Output = io::Result<()>> + Send + 'static;

    /// Opens a connection and transfers ownership of its I/O and driver.
    fn open(
        &self,
    ) -> impl Future<Output = Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>>> + Send;
}

struct SharedClock<R>(Arc<R>);

impl<R: Clock> Clock for SharedClock<R> {
    fn now(&self) -> Instant {
        self.0.now()
    }

    fn sleep_until(&self, deadline: Instant) -> impl Future<Output = ()> + Send + '_ {
        self.0.sleep_until(deadline)
    }
}

struct StreamConn<R: StreamRuntime> {
    core: Connection,
    reader: TaskGuard<R::Handle>,
    writer: TaskGuard<R::Handle>,
    driver: Option<TaskGuard<R::Handle>>,
}

impl<R: StreamRuntime> StreamConn<R> {
    fn shutdown(&self) {
        self.core.shutdown();
        self.reader.cancel();
        self.writer.cancel();
        if let Some(driver) = &self.driver {
            driver.cancel();
        }
    }
}

struct StreamConnector<O: SplitStreamProvider, R: StreamRuntime> {
    opener: O,
    runtime: Arc<R>,
    max_in_flight: usize,
    read_timeout: Duration,
}

impl<O: SplitStreamProvider, R: StreamRuntime> Connector for StreamConnector<O, R> {
    type Conn = StreamConn<R>;

    async fn connect(&self, hooks: PoolHooks) -> Result<Self::Conn> {
        let OpenedStream {
            reader,
            writer,
            driver,
        } = self.opener.open().await?;
        let (core, queue) = Connection::new(self.max_in_flight, self.read_timeout);
        let driver = driver.map(|driver| {
            let shared = Arc::clone(&core.shared);
            self.runtime.spawn_guarded(async move {
                let reason = match driver.await {
                    Ok(()) => "protocol driver ended".to_string(),
                    Err(error) => format!("protocol driver failed: {error}"),
                };
                shared.fail(&Failure::closed(reason));
            })
        });
        let reader =
            self.runtime
                .spawn_guarded(run_reader(reader, Arc::clone(&core.shared), move || {
                    hooks.record_unsolicited()
                }));
        let writer = self.runtime.spawn_guarded(run_writer(
            writer,
            queue,
            Arc::clone(&core.shared),
            self.read_timeout,
            SharedClock(Arc::clone(&self.runtime)),
        ));
        Ok(StreamConn {
            core,
            reader,
            writer,
            driver,
        })
    }

    fn is_alive(&self, conn: &Self::Conn) -> bool {
        !conn.core.shared.is_dead()
            && !conn.reader.is_finished()
            && !conn.writer.is_finished()
            && conn
                .driver
                .as_ref()
                .is_none_or(|driver| !driver.is_finished())
    }

    fn close(&self, conn: &Self::Conn) {
        conn.shutdown();
    }

    fn peer_closed(&self, conn: &Self::Conn) -> bool {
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

/// A pooled, pipelined client for a caller-provided byte-stream transport.
pub struct PipelinedStreamBackend<O: SplitStreamProvider, R: StreamRuntime> {
    pool: RuntimePool<StreamConnector<O, R>, R>,
    runtime: Arc<R>,
    /// How long a query waits for its answer, and how long a write may take.
    read_timeout: Duration,
    /// The longest one call may take in total, retry included.
    call_budget: Duration,
}

impl<O: SplitStreamProvider, R: StreamRuntime> PipelinedStreamBackend<O, R> {
    /// Creates the pool. No task is started and no connection opened until
    /// the first query. `call_budget` is the longest one call may take.
    /// A disabled pool is rejected; use the sequential `StreamBackend`
    /// for connections that must not be reused.
    pub fn new(
        config: PoolConfig,
        opener: O,
        read_timeout: Duration,
        call_budget: Duration,
        transport: &'static str,
        server: &str,
        runtime: Arc<R>,
    ) -> Result<Self> {
        if !config.is_enabled() {
            return Err(Error::Transport(
                "pipelined backend requires an enabled pool".into(),
            ));
        }
        let connector = Arc::new(StreamConnector {
            opener,
            runtime: Arc::clone(&runtime),
            max_in_flight: config.max_in_flight_value(),
            read_timeout,
        });
        Ok(Self {
            pool: RuntimePool::with_runtime(
                config,
                connector,
                read_timeout,
                transport,
                server,
                Arc::clone(&runtime),
            ),
            runtime,
            read_timeout,
            call_budget,
        })
    }

    /// The pool's counters, after retiring connections that have died.
    pub fn stats(&self) -> PoolStats {
        self.pool.sweep();
        self.pool.stats()
    }

    /// Sends `query` on a pooled connection and returns the answer, with the
    /// caller's message id restored.
    pub async fn query(&self, query: &Message) -> Result<Message> {
        let now = self.runtime.now();
        let deadline = now
            .checked_add(self.call_budget)
            .ok_or_else(|| Error::Transport("stream timeout exceeds clock range".into()))?;
        if self.read_timeout.is_zero() || self.runtime.now() >= deadline {
            return Err(Error::Timeout);
        }
        let mut frame = encode_frame(query)?;
        let mut fresh = false;
        loop {
            match self.attempt(frame, query, deadline, fresh).await {
                Ok(answer) => return Ok(answer),
                Err(failed) => {
                    if failed.retry && !fresh && self.runtime.now() < deadline {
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
        let Submitted { rx, mut guard } = match conn.core.submit(frame, || self.runtime.now()) {
            Ok(submitted) => submitted,
            Err(failure) => return Err(connection_failed(failure)),
        };
        let wait_until = self
            .runtime
            .now()
            .checked_add(self.read_timeout)
            .map_or(deadline, |t| t.min(deadline));
        match timeout_at(self.runtime.as_ref(), wait_until, rx)
            .await
            .into_result()
        {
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
                validate_stream_response(query, &answer, IdCheck::Ignore)
                    .map_err(AttemptError::final_)?;
                answer.header.id = query.header.id;
                lease.complete();
                Ok(answer)
            }
        }
    }
}

#[async_trait]
impl<O: SplitStreamProvider, R: StreamRuntime> UpstreamBackend for PipelinedStreamBackend<O, R> {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        self.query(query).await
    }
}
