//! DNS-over-HTTPS over the native HTTP Lattice client.

use std::{io, time::Duration};

use async_lattice::runtime::timer::Clock;
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use http_lattice::{
    http1::{Http1Client, TlsProvider},
    model::{Method, Request, RequestTarget},
    platform::{HttpClient, StreamProvider},
};

use super::{DohMethod, DohResponse, DohTransport, MAX_DNS_MESSAGE};

#[cfg(feature = "lattice-http2")]
use http_lattice::{
    http2::{Http2Client, Scheme},
    platform::HttpAlpn,
};
#[cfg(feature = "lattice-http2")]
use tls_lattice::platform::ClientHandshake;
#[cfg(feature = "lattice-http2")]
use transport_lattice::platform::{TcpConnection, TcpConnector};

enum Client<P: StreamProvider, C> {
    Http1(Http1Client<P, C>),
    #[cfg(feature = "lattice-http2")]
    Http2(Http2Client<P, C>),
}

impl<P: StreamProvider, C: Clock> Client<P, C> {
    fn clock(&self) -> &C {
        match self {
            Self::Http1(client) => client.clock(),
            #[cfg(feature = "lattice-http2")]
            Self::Http2(client) => client.clock(),
        }
    }

    async fn execute(
        &self,
        request: Request,
        deadline: std::time::Instant,
        limit: usize,
    ) -> io::Result<http_lattice::model::Response> {
        match self {
            Self::Http1(client) => client.execute(request, deadline, limit).await,
            #[cfg(feature = "lattice-http2")]
            Self::Http2(client) => client.execute(request, deadline, limit).await,
        }
    }
}

/// HTTPS-only DoH transport. The concrete HTTP client owns its transport,
/// authentication policy and clock. DNS transfers its encoded query as the
/// HTTP body and receives an owned, bounded response. No HTTP framing is
/// implemented here and no additional task is started.
pub struct LatticeDohTransport<P, H, C>
where
    TlsProvider<P, H>: StreamProvider,
{
    client: Client<TlsProvider<P, H>, C>,
    authority: String,
    target: String,
    method: DohMethod,
}

fn transport(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else if tls_lattice::platform::TlsProtocolError::is_io(&error) {
        Error::Tls(error.to_string())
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
        Self::from_client(Client::Http1(client), authority.into(), target.into())
    }

    /// Creates a native DoH HTTP/2 endpoint. The TLS configuration must
    /// offer h2 and verify the host identity; this constructor independently
    /// requires that the peer actually negotiated h2. No HTTP/1 fallback,
    /// replay or shared connection is implicit.
    #[cfg(feature = "lattice-http2")]
    pub fn new_http2(
        provider: TlsProvider<P, H>,
        clock: C,
        authority: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self>
    where
        P: TcpConnector,
        H: ClientHandshake<
                <P::Connection as TcpConnection>::Reader,
                <P::Connection as TcpConnection>::Writer,
            >,
    {
        let authority = authority.into();
        let client = Http2Client::new(
            provider.with_alpn(HttpAlpn::Http2),
            clock,
            authority.as_str(),
            Scheme::Https,
        );
        Self::from_client(Client::Http2(client), authority, target.into())
    }

    fn from_client(
        client: Client<TlsProvider<P, H>, C>,
        authority: String,
        target: String,
    ) -> Result<Self> {
        RequestTarget::new(target.as_str()).map_err(transport)?;
        if !http_lattice::model::semantics::valid_authority(authority.as_bytes()) {
            return Err(Error::Transport("invalid DoH authority".into()));
        }
        Ok(Self {
            client,
            authority,
            target,
            method: DohMethod::Post,
        })
    }

    /// Selects the RFC 8484 wire form. POST remains the default. GET uses
    /// the endpoint path and replaces any query string with one `dns`
    /// parameter, matching the original DNS Lattice GET client.
    #[must_use]
    pub fn with_method(mut self, method: DohMethod) -> Self {
        self.method = method;
        self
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
        let (method, target, body) = match self.method {
            DohMethod::Post => ("POST", self.target.clone(), query),
            DohMethod::Get => {
                let path = self
                    .target
                    .split_once('?')
                    .map_or(self.target.as_str(), |(path, _)| path);
                let mut target =
                    String::with_capacity(path.len() + 5 + query.len().div_ceil(3) * 4);
                target.push_str(path);
                target.push_str("?dns=");
                append_base64url(&query, &mut target);
                ("GET", target, Vec::new())
            }
        };
        let mut request = Request::new(
            Method::new(method).map_err(transport)?,
            RequestTarget::new(target).map_err(transport)?,
            body,
        );
        request
            .headers
            .insert("host", self.authority.as_bytes())
            .map_err(transport)?;
        if self.method == DohMethod::Post {
            request
                .headers
                .insert("content-type", b"application/dns-message".as_slice())
                .map_err(transport)?;
        }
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

/// RFC 4648 URL-safe alphabet, with no trailing padding (RFC 8484).
fn append_base64url(query: &[u8], target: &mut String) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for chunk in query.chunks(3) {
        let bits = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            target.push(char::from(ALPHABET[((bits >> shift) & 63) as usize]));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn encodes_url_safe_base64_without_padding() {
        for (input, expected) in [
            (b"".as_slice(), ""),
            (b"f".as_slice(), "Zg"),
            (b"fo".as_slice(), "Zm8"),
            (b"foo".as_slice(), "Zm9v"),
            (&[0xfb, 0xff], "-_8"),
            (&[0xff, 0xff, 0xff], "____"),
        ] {
            let mut actual = String::from("/dns-query?dns=");
            super::append_base64url(input, &mut actual);
            assert_eq!(actual, format!("/dns-query?dns={expected}"));
        }
    }
}
