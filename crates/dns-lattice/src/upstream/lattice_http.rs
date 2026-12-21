//! DNS-over-HTTPS over the native HTTP Lattice client.

use std::{io, time::Duration};

use async_lattice::runtime::timer::Clock;
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use http_lattice::{
    http1::{Http1Client, TlsProvider},
    model::Request,
    platform::{HttpClient, StreamProvider},
};

use super::{DohMethod, DohResponse, DohTransport, MAX_DNS_MESSAGE, lattice_doh_wire as wire};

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
        wire::validate_endpoint(&authority, &target)?;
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
        let (request, deadline) = wire::request(
            self.method,
            &self.authority,
            &self.target,
            query,
            self.client.clock().now(),
            timeout,
        )?;
        let response = self
            .client
            .execute(request, deadline, max_response_bytes.min(MAX_DNS_MESSAGE))
            .await
            .map_err(transport)?;
        wire::response(response)
    }
}
