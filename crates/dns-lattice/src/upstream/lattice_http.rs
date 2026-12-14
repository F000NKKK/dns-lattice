//! DNS-over-HTTPS POST over the native HTTP Lattice client.

use std::{io, time::Duration};

use async_lattice::runtime::timer::Clock;
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use http_lattice::{
    http1::{Http1Client, TlsProvider},
    model::{Method, Request, RequestTarget},
    platform::{HttpClient, StreamProvider},
};

use super::{DohResponse, DohTransport, MAX_DNS_MESSAGE};

/// HTTPS-only DoH transport. The concrete HTTP client owns its transport,
/// authentication policy and clock. DNS transfers its encoded query as the
/// HTTP body and receives an owned, bounded response. No HTTP framing is
/// implemented here and no additional task is started.
pub struct LatticeDohTransport<P, H, C>
where
    TlsProvider<P, H>: StreamProvider,
{
    client: Http1Client<TlsProvider<P, H>, C>,
    authority: String,
    target: String,
}

fn transport(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else {
        Error::Transport(error.to_string())
    }
}

impl<P, H, C> LatticeDohTransport<P, H, C>
where
    TlsProvider<P, H>: StreamProvider,
    C: Clock,
{
    /// Creates a DoH POST endpoint. The caller must configure matching Host,
    /// transport address and TLS server identity. Only the TLS-backed HTTP
    /// client is accepted; no plaintext fallback or redirect is performed.
    pub fn new(
        client: Http1Client<TlsProvider<P, H>, C>,
        authority: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self> {
        let authority = authority.into();
        let target = target.into();
        RequestTarget::new(target.as_str()).map_err(transport)?;
        http_lattice::model::Header::new("host", authority.as_bytes()).map_err(transport)?;
        if authority.is_empty() {
            return Err(Error::Transport("empty DoH authority".into()));
        }
        Ok(Self {
            client,
            authority,
            target,
        })
    }
}

#[async_trait]
impl<P, H, C> DohTransport for LatticeDohTransport<P, H, C>
where
    P: Send + Sync,
    H: Send + Sync,
    TlsProvider<P, H>: StreamProvider,
    C: Clock,
{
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
        let deadline = self
            .client
            .clock()
            .now()
            .checked_add(timeout)
            .ok_or_else(|| Error::Transport("DoH deadline exceeds clock range".into()))?;
        if timeout.is_zero() {
            return Err(Error::Timeout);
        }
        if query.len() > MAX_DNS_MESSAGE {
            return Err(Error::MessageTooLong);
        }
        let mut request = Request::new(
            Method::new("POST").map_err(transport)?,
            RequestTarget::new(self.target.as_str()).map_err(transport)?,
            query,
        );
        request
            .headers
            .insert("host", self.authority.as_bytes())
            .map_err(transport)?;
        request
            .headers
            .insert("content-type", b"application/dns-message".as_slice())
            .map_err(transport)?;
        request
            .headers
            .insert("accept", b"application/dns-message".as_slice())
            .map_err(transport)?;
        request
            .headers
            .insert("accept-encoding", b"identity".as_slice())
            .map_err(transport)?;
        let response = self
            .client
            .execute(request, deadline, max_response_bytes.min(MAX_DNS_MESSAGE))
            .await
            .map_err(transport)?;
        let mut types = response.headers.values("content-type");
        let content_type = types
            .next()
            .map(|value| std::str::from_utf8(value).map(str::to_owned))
            .transpose()
            .map_err(|_| Error::Transport("invalid DoH Content-Type".into()))?;
        if types.next().is_some()
            || response
                .headers
                .values("content-encoding")
                .any(|value| !value.eq_ignore_ascii_case(b"identity"))
        {
            return Err(Error::Transport("ambiguous or encoded DoH response".into()));
        }
        Ok(DohResponse {
            status: response.status.as_u16(),
            content_type,
            body: response.body,
        })
    }
}
