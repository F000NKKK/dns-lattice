//! Runtime-independent DNS over a caller-provided byte stream.

use super::{
    IdCheck, TcpBackendConfig, UpstreamBackend, decode_upstream_response, encode_frame,
    validate_response,
};
mod pool;
use crate::executor::{
    BoxTask,
    runtime::{
        semaphore::{Permit, Semaphore, TryAcquireError},
        timer::{TimeoutResult, timeout_at_with_timer},
    },
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, Opcode};
use pool::{Connection, IdlePool};
use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

/// An ordered, exclusively owned stream for one DNS request.
///
/// Implementations must respect the timeout of each operation and drop or
/// close a connection after an incomplete operation; a cancelled request is
/// never reused by this backend.
#[async_trait]
pub trait ByteStream: Send {
    /// Writes every byte or returns an error within the timeout.
    async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()>;
    /// Reads exactly `buffer.len()` bytes or returns an error within the timeout.
    async fn read_exact(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<()>;
}

/// Creates byte streams using the application's network and timer driver.
#[async_trait]
pub trait StreamProvider: Send + Sync {
    /// Creates a cancellation-safe timer for a connect or frame exchange.
    /// The timer must wake the caller no earlier than the requested duration.
    fn sleep(&self, duration: Duration) -> BoxTask;

    /// Connects to `server` within `timeout`.
    async fn connect(&self, server: SocketAddr, timeout: Duration) -> Result<Box<dyn ByteStream>>;
}

/// DNS stream backend with caller-provided I/O and no executor dependency.
///
/// Connections are one-shot by default. [`Self::with_idle_pool`] enables
/// sequential reuse; pipelining is not implemented. It can also serve as a
/// stream fallback for [`super::DatagramBackend`]. Connect and exchange phases
/// are independently capped and share the original request budget.
pub struct StreamBackend {
    config: TcpBackendConfig,
    provider: Arc<dyn StreamProvider>,
    pool: IdlePool,
    admission: Option<Arc<Semaphore>>,
}

impl StreamBackend {
    /// Creates a stream backend using the supplied connector.
    pub fn new(config: TcpBackendConfig, provider: Arc<dyn StreamProvider>) -> Self {
        Self {
            config,
            provider,
            pool: IdlePool::disabled(),
            admission: None,
        }
    }

    /// Limits concurrent requests, including connection attempts and retries.
    ///
    /// Waiters are admitted in FIFO order. Queue time counts against the
    /// original connect-plus-read budget; cancellation releases a held permit
    /// or removes a queued waiter. The default has no concurrency limit.
    /// This limit is independent of the number of retained idle connections.
    #[must_use]
    pub fn with_max_in_flight(mut self, limit: NonZeroUsize) -> Self {
        self.admission = Some(Semaphore::new(limit.get()));
        self
    }

    /// Enables a bounded idle connection pool, or disables it when the limit
    /// or timeout is zero. Connections are reused for one query at a time.
    /// Expired idle connections are discarded on the next acquire.
    /// A reused connection that fails at the I/O layer is retried once on a
    /// fresh connection for QUERY messages. Timeouts and invalid responses
    /// are not retried.
    #[must_use]
    pub fn with_idle_pool(mut self, max_idle: usize, idle_timeout: Duration) -> Self {
        self.pool = self.pool.with_idle_config(max_idle, idle_timeout);
        self
    }

    /// Removes expired idle connections and returns the number removed.
    /// Active exchanges are unaffected. Applications can call this method
    /// from their own maintenance schedule; no task is started implicitly.
    pub fn purge_expired_connections(&self) -> usize {
        self.pool.purge_expired()
    }

    /// Limits the age of reusable connections from successful establishment.
    /// A connection that reaches this age is discarded before reuse or on
    /// return to the idle pool; an active request is not interrupted.
    /// Zero disables reuse, and by default there is no maximum age.
    #[must_use]
    pub fn with_max_connection_lifetime(mut self, max_lifetime: Duration) -> Self {
        self.pool = self.pool.with_max_lifetime(max_lifetime);
        self
    }
}

/// Bounds a phase by the remaining lifetime of the original request.
fn phase_budget(deadline: Instant, limit: Duration) -> Result<Duration> {
    let budget = deadline
        .saturating_duration_since(Instant::now())
        .min(limit);
    if budget.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(budget)
    }
}

impl StreamBackend {
    async fn admit_until(&self, deadline: Instant) -> Result<Option<Permit<'_>>> {
        let Some(admission) = &self.admission else {
            return Ok(None);
        };
        let budget = phase_budget(deadline, Duration::MAX)?;
        match admission.try_acquire() {
            Ok(permit) if Instant::now() < deadline => return Ok(Some(permit)),
            Ok(_) => return Err(Error::Timeout),
            Err(TryAcquireError::Closed) => {
                return Err(Error::Transport("stream admission closed".into()));
            }
            Err(TryAcquireError::NoPermits) => {}
        }
        let budget = phase_budget(deadline, budget)?;
        match timeout_at_with_timer(
            deadline,
            self.provider.sleep(budget),
            admission.acquire(),
        )
        .await
        {
            TimeoutResult::Value(Ok(permit)) => Ok(Some(permit)),
            TimeoutResult::Value(Err(_)) => Err(Error::Transport("stream admission closed".into())),
            TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }

    async fn connect_until(&self, deadline: Instant) -> Result<Connection> {
        let budget = phase_budget(deadline, self.config.connect_timeout)?;
        let phase_deadline = Instant::now()
            .checked_add(budget)
            .ok_or_else(|| Error::Transport("stream timeout exceeds clock range".into()))?
            .min(deadline);
        let budget = phase_budget(phase_deadline, budget)?;
        match timeout_at_with_timer(
            phase_deadline,
            self.provider.sleep(budget),
            self.provider.connect(self.config.server, budget),
        )
        .await
        {
            TimeoutResult::Value(result) if Instant::now() < phase_deadline => {
                result.map(Connection::new)
            }
            TimeoutResult::Value(_) | TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }

    async fn exchange_until(
        &self,
        connection: &mut Connection,
        frame: &[u8],
        query: &Message,
        deadline: Instant,
    ) -> std::result::Result<Message, ExchangeError> {
        let budget = phase_budget(deadline, self.config.read_timeout).map_err(ExchangeError::Io)?;
        let phase_deadline = Instant::now()
            .checked_add(budget)
            .ok_or_else(|| {
                ExchangeError::Io(Error::Transport(
                    "stream timeout exceeds clock range".into(),
                ))
            })?
            .min(deadline);
        let budget = phase_budget(phase_deadline, budget).map_err(ExchangeError::Io)?;
        match timeout_at_with_timer(
            phase_deadline,
            self.provider.sleep(budget),
            exchange(
                connection.stream.as_mut(),
                frame,
                query,
                budget,
                &mut connection.response_buffer,
            ),
        )
        .await
        {
            TimeoutResult::Value(result) if Instant::now() < phase_deadline => result,
            TimeoutResult::Value(_) | TimeoutResult::Elapsed => {
                Err(ExchangeError::Io(Error::Timeout))
            }
        }
    }
}

enum ExchangeError {
    Io(Error),
    Response(Error),
}

async fn exchange(
    stream: &mut dyn ByteStream,
    frame: &[u8],
    query: &Message,
    timeout: Duration,
    response_buffer: &mut Vec<u8>,
) -> std::result::Result<Message, ExchangeError> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        ExchangeError::Io(Error::Transport(
            "stream timeout exceeds clock range".into(),
        ))
    })?;
    let remaining = || {
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            Err(ExchangeError::Io(Error::Timeout))
        } else {
            Ok(budget)
        }
    };
    stream
        .write_all(frame, remaining()?)
        .await
        .map_err(ExchangeError::Io)?;
    let mut length_bytes = [0; 2];
    stream
        .read_exact(&mut length_bytes, remaining()?)
        .await
        .map_err(ExchangeError::Io)?;
    response_buffer.resize(usize::from(u16::from_be_bytes(length_bytes)), 0);
    stream
        .read_exact(response_buffer, remaining()?)
        .await
        .map_err(ExchangeError::Io)?;
    let response = decode_upstream_response(response_buffer).map_err(ExchangeError::Response)?;
    validate_response(query, &response, IdCheck::Match).map_err(ExchangeError::Response)?;
    Ok(response)
}

#[async_trait]
impl UpstreamBackend for StreamBackend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let total = self
            .config
            .connect_timeout
            .saturating_add(self.config.read_timeout);
        let deadline = Instant::now()
            .checked_add(total)
            .ok_or_else(|| Error::Transport("stream timeout exceeds clock range".into()))?;
        if self.config.read_timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let _permit = self.admit_until(deadline).await?;
        let frame = encode_frame(query)?;
        let idle = self.pool.take();
        let reused = idle.is_some();
        let mut stream = match idle {
            Some(stream) => stream,
            None => self.connect_until(deadline).await?,
        };
        match self
            .exchange_until(&mut stream, &frame, query, deadline)
            .await
        {
            Ok(response) => {
                self.pool.put(stream);
                Ok(response)
            }
            Err(ExchangeError::Io(Error::Transport(_)))
                if reused && query.header.opcode == Opcode::Query =>
            {
                drop(stream);
                let mut fresh = self.connect_until(deadline).await?;
                match self
                    .exchange_until(&mut fresh, &frame, query, deadline)
                    .await
                {
                    Ok(response) => {
                        self.pool.put(fresh);
                        Ok(response)
                    }
                    Err(ExchangeError::Io(error) | ExchangeError::Response(error)) => Err(error),
                }
            }
            Err(ExchangeError::Io(error) | ExchangeError::Response(error)) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests;
