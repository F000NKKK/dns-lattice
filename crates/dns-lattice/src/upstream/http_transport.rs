//! DNS-over-HTTPS using an application-provided HTTP transport.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_lattice::{
    executor::BackgroundExecutor,
    runtime::timer::{TimeoutError, timeout_with_deadline},
};

use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;

use super::{IdCheck, UpstreamBackend, encode_zero_id_query, validate_response};

/// The DoH request's HTTP method (RFC 8484 §4.1). Both wire formats carry
/// the DNS query in `application/dns-message` wire format; they differ
/// only in how the request body is transmitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DohMethod {
    /// GET with the base64url-encoded query in the `dns` URI query
    /// parameter (RFC 8484 §4.1, second bullet).
    Get,
    /// POST with the raw wire-format query as the request body and
    /// `content-type: application/dns-message` (RFC 8484 §4.1, first
    /// bullet).
    Post,
}

/// Maximum wire-format DNS response size accepted over HTTPS.
pub const MAX_DNS_MESSAGE: usize = 65_535;

/// Bounded response assembly for streaming HTTP transports.
///
/// Oversize chunks are rejected before modifying the buffer. A transport
/// can transfer ownership of its first contiguous chunk without copying.
pub struct DohBody {
    bytes: Vec<u8>,
    limit: usize,
}

impl DohBody {
    /// Creates an empty body with a limit no greater than the DNS wire limit.
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit: limit.min(MAX_DNS_MESSAGE),
        }
    }

    fn check(&self, len: usize) -> Result<()> {
        if len > self.limit - self.bytes.len() {
            return Err(Error::Transport(
                "DoH response exceeds DNS message limit".into(),
            ));
        }
        Ok(())
    }

    /// Appends a borrowed chunk after checking the complete body limit.
    pub fn append(&mut self, chunk: &[u8]) -> Result<()> {
        self.check(chunk.len())?;
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// Accepts an owned contiguous chunk, moving the first allocation.
    pub fn append_owned(&mut self, chunk: Vec<u8>) -> Result<()> {
        self.check(chunk.len())?;
        if self.bytes.is_empty() {
            self.bytes = chunk;
        } else {
            self.bytes.extend_from_slice(&chunk);
        }
        Ok(())
    }

    /// Transfers the complete body to the DNS decoder.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// HTTP response returned by a [`DohTransport`].
pub struct DohResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response Content-Type header, when present.
    pub content_type: Option<String>,
    /// Complete response body, subject to the requested size limit.
    pub body: Vec<u8>,
}

/// HTTP transport for DNS-over-HTTPS, supplied and configured by the caller.
///
/// Implementations own the endpoint, HTTP method, TLS verification, HTTP
/// version, connection reuse and scheduling. They must send the query in the
/// DNS wire format, advertise `application/dns-message`, and ensure the
/// complete exchange respects `timeout`. A response body larger than
/// `max_response_bytes` must be rejected while reading, before buffering it
/// in full. Dropping the returned future must cancel or safely abandon the
/// HTTP exchange without confusing a subsequent request.
#[async_trait]
pub trait DohTransport: Send + Sync {
    /// Exchanges a wire-format DNS query for an HTTP response.
    async fn exchange(
        &self,
        query: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<DohResponse>;

    /// Transfers the encoded query to transports that can consume its allocation.
    /// Existing borrowed-buffer implementations remain source compatible.
    async fn exchange_owned(
        &self,
        query: Vec<u8>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<DohResponse> {
        self.exchange(&query, timeout, max_response_bytes).await
    }
}

/// DNS-over-HTTPS backend using the application's HTTP client.
///
/// The HTTP transport is responsible for TLS authentication and for enforcing
/// the response-size and timeout limits. An optional caller-owned executor
/// additionally enforces an outer deadline, even for an unresponsive transport. The backend validates HTTP metadata
/// and DNS response identity before returning the answer to the resolver.
pub struct HttpBackend {
    transport: Arc<dyn DohTransport>,
    timeout: Duration,
    executor: Option<Arc<dyn BackgroundExecutor>>,
}
impl HttpBackend {
    /// Creates a backend with an application-configured DoH transport.
    pub fn new(transport: Arc<dyn DohTransport>, timeout: Duration) -> Self {
        Self {
            transport,
            timeout,
            executor: None,
        }
    }

    /// Enforces the complete exchange deadline using the application's timer.
    /// The executor's sleep must use the same monotonic time domain as
    /// std::time::Instant. No background task is spawned by this backend.
    pub fn with_executor(mut self, executor: Arc<dyn BackgroundExecutor>) -> Self {
        self.executor = Some(executor);
        self
    }
}

#[async_trait]
impl UpstreamBackend for HttpBackend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| Error::Transport("HTTP timeout exceeds clock range".into()))?;
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let wire = encode_zero_id_query(query)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        let exchange = self
            .transport
            .exchange_owned(wire, remaining, MAX_DNS_MESSAGE);
        let outcome = if let Some(executor) = &self.executor {
            let timer = executor.sleep(deadline.saturating_duration_since(Instant::now()));
            match timeout_with_deadline(timer, || Instant::now() >= deadline, exchange).await {
                Ok(result) => result,
                Err(TimeoutError::Elapsed) => return Err(Error::Timeout),
            }
        } else {
            // The original transport contract bounds its own I/O.
            exchange.await
        };
        // Apply the absolute deadline before propagating either a response or
        // a transport error. A late failure is still a missed query deadline.
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let response = outcome?;
        if !(200..300).contains(&response.status) {
            return Err(Error::Transport(format!(
                "DoH server returned HTTP status {}",
                response.status
            )));
        }
        let is_dns = response
            .content_type
            .as_deref()
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/dns-message"));
        if !is_dns {
            return Err(Error::Transport(
                "DoH response has invalid Content-Type".into(),
            ));
        }
        if response.body.len() > MAX_DNS_MESSAGE {
            return Err(Error::Transport(
                "DoH response exceeds DNS message limit".into(),
            ));
        }
        let mut answer = Message::decode_exact(&response.body)
            .map_err(|error| Error::Transport(format!("undecodable upstream response: {error}")))?;
        validate_response(query, &answer, IdCheck::Ignore)?;
        answer.header.id = query.header.id;
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests;
