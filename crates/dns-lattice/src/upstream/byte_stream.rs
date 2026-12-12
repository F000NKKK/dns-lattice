//! Runtime-independent DNS over a caller-provided byte stream.

use super::{
    IdCheck, TcpBackendConfig, UpstreamBackend, decode_upstream_response, validate_response,
};
mod pool;
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, Opcode};
use pool::IdlePool;
use std::{
    net::SocketAddr,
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
    /// Connects to `server` within `timeout`.
    async fn connect(&self, server: SocketAddr, timeout: Duration) -> Result<Box<dyn ByteStream>>;
}

/// DNS stream backend with caller-provided I/O and no executor dependency.
///
/// Connections are one-shot by default. [`Self::with_idle_pool`] enables
/// sequential reuse; pipelining is not implemented. It can also serve as a
/// stream fallback for [`super::DatagramBackend`].
pub struct StreamBackend {
    config: TcpBackendConfig,
    provider: Arc<dyn StreamProvider>,
    pool: IdlePool,
}

impl StreamBackend {
    /// Creates a stream backend using the supplied connector.
    pub fn new(config: TcpBackendConfig, provider: Arc<dyn StreamProvider>) -> Self {
        Self {
            config,
            provider,
            pool: IdlePool::disabled(),
        }
    }

    /// Enables a bounded idle connection pool, or disables it when the limit
    /// or timeout is zero. Connections are reused for one query at a time.
    /// Expired idle connections are discarded on the next acquire.
    /// A reused connection that fails at the I/O layer is retried once on a
    /// fresh connection for QUERY messages. Timeouts and invalid responses
    /// are not retried.
    #[must_use]
    pub fn with_idle_pool(mut self, max_idle: usize, idle_timeout: Duration) -> Self {
        self.pool = IdlePool::new(max_idle, idle_timeout);
        self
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
    let mut response = vec![0; usize::from(u16::from_be_bytes(length_bytes))];
    stream
        .read_exact(&mut response, remaining()?)
        .await
        .map_err(ExchangeError::Io)?;
    let response = decode_upstream_response(&response).map_err(ExchangeError::Response)?;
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
        let remaining = |limit: Duration| -> Result<Duration> {
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .min(limit);
            if budget.is_zero() {
                Err(Error::Timeout)
            } else {
                Ok(budget)
            }
        };
        let payload = query.encode()?;
        let length = u16::try_from(payload.len()).map_err(|_| Error::MessageTooLong)?;
        let mut frame = Vec::with_capacity(payload.len() + 2);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&payload);
        let idle = self.pool.take();
        let reused = idle.is_some();
        let mut stream = match idle {
            Some(stream) => stream,
            None => {
                self.provider
                    .connect(self.config.server, remaining(self.config.connect_timeout)?)
                    .await?
            }
        };
        match exchange(
            stream.as_mut(),
            &frame,
            query,
            remaining(self.config.read_timeout)?,
        )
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
                let mut fresh = self
                    .provider
                    .connect(self.config.server, remaining(self.config.connect_timeout)?)
                    .await?;
                match exchange(
                    fresh.as_mut(),
                    &frame,
                    query,
                    remaining(self.config.read_timeout)?,
                )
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
