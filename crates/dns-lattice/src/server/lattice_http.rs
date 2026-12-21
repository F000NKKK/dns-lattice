//! Native HTTP/1.1 and HTTP/2 DNS-over-HTTPS listeners.
use std::{future::Future, io, num::NonZeroUsize, time::Instant};

use async_lattice::{
    io::{AsyncRead, AsyncWrite},
    runtime::timer::{Clock, timeout_at},
};
use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use futures_util::future::select;
use http_lattice::{
    http1::{RequestReader, write_response_until},
    model::{Headers, Request, RequestTarget, Response, StatusCode, Version, semantics::trim_ows},
};
use tls_lattice::platform::{DuplexTlsSession, ServerHandshake, TlsSession};
use transport_lattice::platform::{TcpConnection, TcpListener};

use super::{
    RequestHandler, TlsListenerTimeouts,
    transport_stream::{deadline, outcome, serve_connections_until, yield_connection},
};
use crate::upstream::MAX_DNS_MESSAGE;

const DNS_MEDIA: &[u8] = b"application/dns-message";

/// Settings shared by native HTTP/1.1 and HTTP/2 DoH listeners.
pub struct NativeDohListenerSettings {
    /// Origin path, without a query string (typically /dns-query).
    pub path: String,
    /// Maximum number of accepted connections, including handshakes.
    pub max_connections: NonZeroUsize,
    /// Time budgets for the handshake, each HTTP request and its response.
    /// Resolution and response writing share the response budget.
    pub timeouts: TlsListenerTimeouts,
}

/// Configuration alias for existing HTTP/1.1 listeners.
pub type DohHttp1Config = NativeDohListenerSettings;

#[derive(Clone, Copy)]
enum Protocol {
    Http1,
    #[cfg(feature = "lattice-http2")]
    Http2(NonZeroUsize),
}

impl Protocol {
    fn alpn(self) -> http_lattice::platform::HttpAlpn {
        match self {
            Self::Http1 => http_lattice::platform::HttpAlpn::Http1,
            #[cfg(feature = "lattice-http2")]
            Self::Http2(_) => http_lattice::platform::HttpAlpn::Http2,
        }
    }
}

async fn accept_doh_session<S: TlsSession>(
    handshake: impl Future<Output = io::Result<S>>,
    protocol: Protocol,
    clock: &impl Clock,
    end: Instant,
) -> io::Result<S> {
    timeout_at(clock, end, async {
        let session = handshake.await?;
        // Completion and ALPN can occur in the same poll. Do not start
        // close-notify I/O for a session whose TLS budget already elapsed.
        if clock.now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        protocol.alpn().validate_session(session).await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

fn io_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else {
        Error::Transport(error.to_string())
    }
}

impl RequestHandler {
    /// Serves DNS-over-HTTPS over HTTP/1.1 with the selected TLS engine.
    /// Only HTTP/1.1 or an absent ALPN is accepted. No plaintext fallback
    /// occurs. A failed connection does not terminate the listener, and
    /// shutdown cancels all in-progress connections and handshakes.
    pub async fn serve_transport_doh_http1_until<L, H>(
        &self,
        listener: &L,
        handshake: &H,
        clock: &impl Clock,
        config: &DohHttp1Config,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()>
    where
        L: TcpListener,
        H: ServerHandshake<
                <L::Connection as TcpConnection>::Reader,
                <L::Connection as TcpConnection>::Writer,
            >,
        H::Session: DuplexTlsSession,
    {
        self.serve_native_doh_until(
            listener,
            handshake,
            clock,
            config,
            Protocol::Http1,
            shutdown,
        )
        .await
    }

    /// Serves inbound HTTP/2 DoH with mandatory h2 ALPN, no protocol fallback,
    /// and one request per connection. After the handshake, a single I/O
    /// deadline covers the HTTP/2 preface through resolution and response.
    #[cfg(feature = "lattice-http2")]
    pub async fn serve_transport_doh_http2_until<L, H>(
        &self,
        listener: &L,
        handshake: &H,
        clock: &impl Clock,
        config: &NativeDohListenerSettings,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()>
    where
        L: TcpListener,
        H: ServerHandshake<
                <L::Connection as TcpConnection>::Reader,
                <L::Connection as TcpConnection>::Writer,
            >,
        H::Session: DuplexTlsSession,
    {
        self.serve_transport_doh_http2_sequential_until(
            listener,
            handshake,
            clock,
            config,
            NonZeroUsize::MIN,
            shutdown,
        )
        .await
    }

    /// Opt in to sequential DNS exchanges on the same h2 TLS connection.
    /// The I/O budget is one absolute deadline after handshake, including idle
    /// time, DNS resolution and writes. It is not renewed after each answer.
    /// The connection closes after the configured count of HTTP replies.
    /// No multiplexing, retry, or client-side connection pool is implied.
    #[cfg(feature = "lattice-http2")]
    pub async fn serve_transport_doh_http2_sequential_until<L, H>(
        &self,
        listener: &L,
        handshake: &H,
        clock: &impl Clock,
        config: &NativeDohListenerSettings,
        max_responses: NonZeroUsize,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()>
    where
        L: TcpListener,
        H: ServerHandshake<
                <L::Connection as TcpConnection>::Reader,
                <L::Connection as TcpConnection>::Writer,
            >,
        H::Session: DuplexTlsSession,
    {
        self.serve_native_doh_until(
            listener,
            handshake,
            clock,
            config,
            Protocol::Http2(max_responses),
            shutdown,
        )
        .await
    }

    async fn serve_native_doh_until<L, H>(
        &self,
        listener: &L,
        handshake: &H,
        clock: &impl Clock,
        config: &NativeDohListenerSettings,
        protocol: Protocol,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()>
    where
        L: TcpListener,
        H: ServerHandshake<
                <L::Connection as TcpConnection>::Reader,
                <L::Connection as TcpConnection>::Writer,
            >,
        H::Session: DuplexTlsSession,
    {
        if config.path.contains('?') || RequestTarget::new(config.path.as_str()).is_err() {
            return Err(Error::Transport("invalid DoH listener path".into()));
        }
        serve_connections_until(
            listener,
            config.max_connections,
            shutdown,
            |connection| async move {
                let Ok(end) = deadline(clock, config.timeouts.handshake) else {
                    return;
                };
                let (rx, tx) = connection.split();
                let Ok(session) = accept_doh_session(
                    async { handshake.accept(rx, tx).await },
                    protocol,
                    clock,
                    end,
                )
                .await
                else {
                    return;
                };
                if let Ok((rx, tx, driver)) = session.into_duplex() {
                    let http = std::pin::pin!(async {
                        match protocol {
                            Protocol::Http1 => {
                                self.serve_doh_http1_session(rx, tx, clock, config).await
                            }
                            #[cfg(feature = "lattice-http2")]
                            Protocol::Http2(max_responses) => {
                                self.serve_doh_http2_session(rx, tx, clock, config, max_responses)
                                    .await
                            }
                        }
                    });
                    let driver = std::pin::pin!(driver);
                    // Neither job is detached. Ending either drops the other.
                    let _ = select(http, driver).await;
                }
            },
        )
        .await
    }

    #[cfg(feature = "lattice-http2")]
    async fn serve_doh_http2_session(
        &self,
        reader: impl AsyncRead,
        writer: impl AsyncWrite,
        clock: &impl Clock,
        config: &NativeDohListenerSettings,
        max_responses: NonZeroUsize,
    ) -> Result<()> {
        use http_lattice::http2::{
            Config, Scheme,
            server::{ServeOptions, serve_sequential_until},
        };
        let options = ServeOptions {
            scheme: Scheme::Https,
            config: Config::default(),
            max_request_bytes: MAX_DNS_MESSAGE,
            max_response_bytes: MAX_DNS_MESSAGE,
        };
        let end = deadline(clock, config.timeouts.io)?;
        serve_sequential_until(
            reader,
            writer,
            clock,
            end,
            options,
            max_responses,
            |request| async move {
                self.doh_response(&request, &config.path, Version::Http2)
                    .await
            },
        )
        .await
        .map_err(io_error)
    }

    async fn serve_doh_http1_session(
        &self,
        reader: impl AsyncRead,
        mut writer: impl AsyncWrite,
        clock: &impl Clock,
        config: &DohHttp1Config,
    ) -> Result<()> {
        let mut reader = RequestReader::new(reader);
        loop {
            let end = deadline(clock, config.timeouts.io)?;
            let Some(request) = reader
                .read_until(clock, end, MAX_DNS_MESSAGE)
                .await
                .map_err(io_error)?
            else {
                return Ok(());
            };
            let end = deadline(clock, config.timeouts.io)?;
            let response = outcome(
                timeout_at(clock, end, async {
                    self.doh_response(&request.request, &config.path, Version::Http11)
                        .await
                        .map_err(io_error)
                })
                .await,
            )?;
            write_response_until(&mut writer, clock, end, &request, &response, false)
                .await
                .map_err(io_error)?;
            if request.close_requested {
                return Ok(());
            }
            yield_connection().await;
        }
    }

    async fn doh_response(
        &self,
        request: &Request,
        path: &str,
        version: Version,
    ) -> io::Result<Response> {
        let (code, body) = match extract_query(request, path) {
            Err(status) => (status, Vec::new()),
            Ok(query) => match self.answer_message(&query).await.encode() {
                Ok(body) if body.len() <= MAX_DNS_MESSAGE => (200, body),
                _ => (500, Vec::new()),
            },
        };
        let mut headers = Headers::default();
        if code == 200 {
            headers.insert("content-type", DNS_MEDIA)?;
            headers.insert("cache-control", b"no-store".as_slice())?;
        }
        Ok(Response {
            version,
            status: StatusCode::new(code)?,
            headers,
            trailers: Headers::default(),
            body,
        })
    }
}

fn extract_query(request: &Request, path: &str) -> std::result::Result<Message, u16> {
    let target = request.target.as_str();
    let (actual_path, query_string) = target.split_once('?').unwrap_or((target, ""));
    if actual_path != path {
        return Err(404);
    }
    let decoded;
    let bytes = match request.method.as_str() {
        "GET" if request.body.is_empty() => {
            let mut values = query_string.split('&').filter_map(|pair| {
                let (name, value) = pair.split_once('=')?;
                (name == "dns").then_some(value)
            });
            let value = values.next().ok_or(400u16)?;
            if values.next().is_some() {
                return Err(400);
            }
            decoded = decode_query_parameter(value).ok_or(400u16)?;
            decoded.as_slice()
        }
        "POST" => {
            let mut media = request.headers.values("content-type");
            if !media
                .next()
                .is_some_and(|value| trim_ows(value).eq_ignore_ascii_case(DNS_MEDIA))
                || media.next().is_some()
                || request
                    .headers
                    .values("content-encoding")
                    .any(|value| !trim_ows(value).eq_ignore_ascii_case(b"identity"))
            {
                return Err(415);
            }
            request.body.as_slice()
        }
        _ => return Err(400),
    };
    if !(12..=MAX_DNS_MESSAGE).contains(&bytes.len()) {
        return Err(400);
    }
    Message::decode_exact(bytes)
        .ok()
        .filter(|query| !query.header.qr)
        .ok_or(400)
}

fn decode_query_parameter(encoded: &str) -> Option<Vec<u8>> {
    let len = encoded.len();
    let size = len.checked_mul(3)? / 4;
    if size > MAX_DNS_MESSAGE || len % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::with_capacity(size);
    let mut acc = 0u16;
    let mut bits = 0;
    for byte in encoded.bytes() {
        let sextet = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u16::from(sextet);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Require canonical unpadded base64url, including unused tail bits.
    (acc == 0).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_skips_alpn_and_close_when_handshake_finishes_at_its_deadline() {
        use std::{
            future::pending,
            sync::atomic::{AtomicBool, Ordering},
            task::{Context, Poll, Waker},
            time::Duration,
        };

        struct ClockAtDeadline<'a> {
            start: Instant,
            end: Instant,
            elapsed: &'a AtomicBool,
        }
        impl Clock for ClockAtDeadline<'_> {
            fn now(&self) -> Instant {
                if self.elapsed.load(Ordering::Relaxed) {
                    self.end
                } else {
                    self.start
                }
            }
            async fn sleep_until(&self, _: Instant) {
                pending().await
            }
        }

        #[derive(Default)]
        struct Events {
            alpn: AtomicBool,
            close: AtomicBool,
        }

        struct BadAlpnSession<'a>(&'a Events);
        impl AsyncRead for BadAlpnSession<'_> {
            async fn read_append(&mut self, _: &mut Vec<u8>) -> io::Result<usize> {
                panic!("unexpected application read")
            }
        }
        impl AsyncWrite for BadAlpnSession<'_> {
            async fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                panic!("unexpected application write")
            }
            async fn flush(&mut self) -> io::Result<()> {
                panic!("unexpected application flush")
            }
        }
        impl TlsSession for BadAlpnSession<'_> {
            fn version(&self) -> tls_lattice::model::TlsVersion {
                tls_lattice::model::TlsVersion::Tls13
            }
            fn alpn(&self) -> Option<&[u8]> {
                self.0.alpn.store(true, Ordering::Relaxed);
                Some(b"unexpected")
            }
            async fn close(self) -> io::Result<()> {
                self.0.close.store(true, Ordering::Relaxed);
                Ok(())
            }
        }

        let start = Instant::now();
        for elapsed_on_return in [true, false] {
            let elapsed = AtomicBool::new(false);
            let clock = ClockAtDeadline {
                start,
                end: start + Duration::from_secs(3),
                elapsed: &elapsed,
            };
            let events = Events::default();
            let handshake = async {
                elapsed.store(elapsed_on_return, Ordering::Relaxed);
                Ok(BadAlpnSession(&events))
            };
            let mut accept = std::pin::pin!(accept_doh_session(
                handshake,
                Protocol::Http1,
                &clock,
                clock.end,
            ));
            let Poll::Ready(Err(error)) = accept
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("the scripted handshake must fail in one poll");
            };
            assert_eq!(
                error.kind(),
                if elapsed_on_return {
                    io::ErrorKind::TimedOut
                } else {
                    io::ErrorKind::InvalidData
                },
            );
            assert_eq!(events.alpn.load(Ordering::Relaxed), !elapsed_on_return);
            assert_eq!(events.close.load(Ordering::Relaxed), !elapsed_on_return);
        }
    }

    #[test]
    fn decodes_canonical_unpadded_base64url() {
        for (input, bytes) in [
            ("", &[][..]),
            ("Zg", b"f"),
            ("Zm8", b"fo"),
            ("Zm9v", b"foo"),
            ("-_8", &[251, 255]),
        ] {
            assert_eq!(decode_query_parameter(input).as_deref(), Some(bytes));
        }
        for input in ["A", "Zg=", "Zh", "Zm9", "+/8", "%2F"] {
            assert_eq!(decode_query_parameter(input), None);
        }
    }
}
