//! DNS-over-HTTPS using an application-provided HTTP transport.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;

use super::{IdCheck, UpstreamBackend, decode_upstream_response, validate_response};

const MAX_DNS_MESSAGE: usize = 65535;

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
}

/// DNS-over-HTTPS backend using the application's HTTP client.
///
/// The HTTP transport is responsible for TLS authentication and for enforcing
/// the response-size and timeout limits. The backend validates HTTP metadata
/// and DNS response identity before returning the answer to the resolver.
pub struct HttpBackend {
    transport: Arc<dyn DohTransport>,
    timeout: Duration,
}
impl HttpBackend {
    /// Creates a backend with an application-configured DoH transport.
    pub fn new(transport: Arc<dyn DohTransport>, timeout: Duration) -> Self {
        Self { transport, timeout }
    }
}

#[async_trait]
impl UpstreamBackend for HttpBackend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if self.timeout.is_zero() {
            return Err(Error::Timeout);
        }
        let mut wire_query = query.clone();
        wire_query.header.id = 0;
        let response = self
            .transport
            .exchange(&wire_query.encode()?, self.timeout, MAX_DNS_MESSAGE)
            .await?;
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
        let mut answer = decode_upstream_response(&response.body)?;
        validate_response(query, &answer, IdCheck::Ignore)?;
        answer.header.id = query.header.id;
        Ok(answer)
    }
}

#[cfg(test)]
mod tests;
