//! DNS-over-HTTPS through an explicit authenticated HTTP/3 provider.

use std::{net::SocketAddr, time::Duration};

use async_lattice::runtime::timer::Clock;
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use http_lattice::{http3::Http3Client, platform::HttpClient};
use quic_lattice::platform::ClientEndpoint;

use super::{DohMethod, DohResponse, DohTransport, MAX_DNS_MESSAGE, lattice_doh_wire as wire};

/// DNS-over-HTTPS over HTTP/3 with a caller-provided, authenticated QUIC endpoint.
///
/// The endpoint must authenticate the configured server name and negotiate
/// `h3`. This adapter has no implicit QUIC provider, TLS policy, redirect,
/// connection pool or fallback to another HTTP version.
pub struct LatticeDoh3Transport<E, C> {
    client: Http3Client<E, C>,
    clock: C,
    authority: String,
    target: String,
    method: DohMethod,
}

impl<E: ClientEndpoint, C: Clock + Clone> LatticeDoh3Transport<E, C> {
    /// Configures one DoH POST endpoint. The supplied clock and its clone
    /// should observe the same monotonic time source.
    pub fn new(
        endpoint: E,
        clock: C,
        remote: SocketAddr,
        server_name: impl Into<String>,
        authority: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self> {
        let authority = authority.into();
        let target = target.into();
        let server_name = server_name.into();
        wire::validate_endpoint(&authority, &target)?;
        if server_name.is_empty() {
            return Err(Error::Transport("empty DoH/3 TLS server name".into()));
        }
        let client = Http3Client::new(
            endpoint,
            clock.clone(),
            remote,
            server_name,
            authority.as_str(),
        );
        Ok(Self {
            client,
            clock,
            authority,
            target,
            method: DohMethod::Post,
        })
    }

    /// Selects the RFC 8484 GET or POST wire form. POST is the default.
    #[must_use]
    pub fn with_method(mut self, method: DohMethod) -> Self {
        self.method = method;
        self
    }
}

#[async_trait]
impl<E: ClientEndpoint, C: Clock> DohTransport for LatticeDoh3Transport<E, C> {
    async fn exchange(
        &self,
        query: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<DohResponse> {
        self.exchange_owned(query.to_vec(), timeout, max_response_bytes)
            .await
    }

    async fn exchange_owned(
        &self,
        query: Vec<u8>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<DohResponse> {
        let (request, deadline) = wire::request(
            self.method,
            &self.authority,
            &self.target,
            query,
            self.clock.now(),
            timeout,
        )?;
        let response = self
            .client
            .execute(request, deadline, max_response_bytes.min(MAX_DNS_MESSAGE))
            .await
            .map_err(wire::transport)?;
        wire::response(response)
    }
}

#[cfg(test)]
mod tests;
