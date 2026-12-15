use std::{num::NonZeroUsize, time::Duration};

use async_lattice::native::Runtime;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tls_lattice::{
    platform::ServerHandshake,
    rustls::{ClientConfig, RustlsClient, RustlsServer, ServerConfig, pki_types::PrivateKeyDer},
};
use transport_lattice::{
    NativeProvider,
    platform::{TcpBind, TcpListener},
};

use crate::upstream::validate_response;

use super::*;

fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = cert.der().clone();
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    #[allow(deprecated)]
    #[cfg(feature = "lattice-tls-ring")]
    let crypto = Arc::new(tls_lattice::rustls::crypto::ring::default_provider());
    #[cfg(all(not(feature = "lattice-tls-ring"), feature = "lattice-tls-aws-lc"))]
    let crypto = Arc::new(tls_lattice::rustls::crypto::aws_lc_rs::default_provider());
    let server = ServerConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = tls_lattice::rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

fn query() -> Message {
    Message {
        header: Header {
            id: 21,
            qr: false,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            authenticated_data: false,
            checking_disabled: false,
            rcode: Rcode::NoError,
        },
        questions: vec![Question {
            name: Name::from_ascii("example.com").unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    }
}

fn roundtrip(name: &'static str, valid: bool) {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = TransportTlsBackend::new(
                TcpBackendConfig {
                    server: address,
                    connect_timeout: timeout,
                    read_timeout: timeout,
                },
                provider,
                RustlsClient::new(client_config, name.try_into().unwrap()),
                Arc::clone(&clock),
            )
            .with_sequential_pool(
                NonZeroUsize::new(1).unwrap(),
                Duration::from_secs(30),
                Duration::from_secs(60),
            );
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let result = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await;
                if !valid {
                    assert!(result.is_err());
                    return;
                }
                let mut session = result.unwrap();
                let mut frames = Frames::default();
                for _ in 0..2 {
                    let mut answer =
                        Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                    answer.header.qr = true;
                    write_frame(&mut session, &answer.encode().unwrap())
                        .await
                        .unwrap();
                }
            };
            let client = async {
                let mut request = query();
                let result = backend.resolve(&request).await;
                if valid {
                    let answer = result.unwrap();
                    assert_eq!(answer.header.id, request.header.id);
                    assert_eq!(answer.questions, request.questions);
                    request.header.id += 1;
                    let answer = backend.resolve(&request).await.unwrap();
                    assert_eq!(answer.header.id, request.header.id);
                    assert_eq!(answer.questions, request.questions);
                } else {
                    assert!(matches!(result, Err(Error::Tls(_))));
                }
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn native_dot_reuses_one_authenticated_session_and_rejects_wrong_identity() {
    roundtrip("localhost", true);
    roundtrip("wrong.example", false);
}

#[test]
fn native_dot_listener_reuses_session_and_survives_failed_handshake() {
    use async_lattice::runtime::oneshot;
    use dns_lattice_model::SplitDnsPolicy;

    use crate::{
        engine::Resolver,
        server::{RequestHandler, TlsListenerTimeouts},
    };

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let handshake = RustlsServer::new(server_config);
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(SplitDnsPolicy::builder().build()).build(),
            ));
            let (done, stop) = oneshot::channel();
            let server = handler.serve_transport_tls_until(
                &listener,
                &handshake,
                &clock,
                NonZeroUsize::new(1).unwrap(),
                TlsListenerTimeouts {
                    handshake: timeout,
                    io: timeout,
                },
                async {
                    stop.await.unwrap();
                },
            );
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                assert!(
                    RustlsClient::new(
                        Arc::clone(&client_config),
                        "wrong.example".try_into().unwrap(),
                    )
                    .connect(reader, writer)
                    .await
                    .is_err()
                );
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                let mut frames = Frames::default();
                for id in [21, 22] {
                    let mut request = query();
                    request.header.id = id;
                    write_frame(&mut session, &request.encode().unwrap())
                        .await
                        .unwrap();
                    let answer = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                    validate_response(&request, &answer, IdCheck::Match).unwrap();
                    assert_eq!(answer.header.rcode, Rcode::ServFail);
                }
                done.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(server, client);
            result.unwrap();
        })
        .unwrap();
}

#[test]
fn native_dot_pipeline_delivers_reordered_responses_on_one_session() {
    use async_lattice::runtime::oneshot;

    use crate::upstream::{PipelinedStreamBackend, PoolConfig};

    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let opener = TransportPipelinedTlsProvider::new(
                TcpBackendConfig {
                    server: address,
                    connect_timeout: timeout,
                    read_timeout: timeout,
                },
                provider,
                RustlsClient::new(client_config, "localhost".try_into().unwrap()),
                Arc::clone(&clock),
            );
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new().max_connections(1).max_in_flight(2),
                opener,
                timeout,
                timeout,
                "dot",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let (done, wait) = oneshot::channel();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let mut session = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                let mut frames = Frames::default();
                let mut first = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                let mut second = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                first.header.qr = true;
                second.header.qr = true;
                write_frame(&mut session, &second.encode().unwrap())
                    .await
                    .unwrap();
                write_frame(&mut session, &first.encode().unwrap())
                    .await
                    .unwrap();
                wait.await.unwrap();
            };
            let client = async {
                let first = query();
                let mut second = query();
                second.header.id = 42;
                second.questions[0].name = Name::from_ascii("other.example").unwrap();
                let (a, b) =
                    async_lattice::join!(backend.resolve(&first), backend.resolve(&second));
                validate_response(&first, &a.unwrap(), IdCheck::Match).unwrap();
                validate_response(&second, &b.unwrap(), IdCheck::Match).unwrap();
                assert_eq!(backend.stats().connections_opened(), 1);
                drop(backend);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[cfg(feature = "lattice-http")]
#[test]
fn native_doh_post_over_http_lattice() {
    native_doh_over_http_lattice(false);
}

#[cfg(feature = "lattice-http")]
#[test]
fn native_doh_get_over_http_lattice() {
    native_doh_over_http_lattice(true);
}

#[cfg(feature = "lattice-http")]
fn native_doh_over_http_lattice(get: bool) {
    use crate::upstream::{DohMethod, HttpBackend, LatticeDohTransport};
    use async_lattice::io::{AsyncRead, write_all};
    use http_lattice::http1::{Http1Client, TlsProvider};

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let client = Http1Client::new(
                TlsProvider::new(
                    provider,
                    address,
                    RustlsClient::new(client_config, "localhost".try_into().unwrap()),
                ),
                clock,
            )
            .with_pool(
                "localhost",
                NonZeroUsize::new(1).unwrap(),
                Duration::from_secs(30),
                Duration::from_secs(60),
            );
            let backend = HttpBackend::new(
                Arc::new(if get {
                    LatticeDohTransport::new(client, "localhost", "/dns-query?dns=ignored")
                        .unwrap()
                        .with_method(DohMethod::Get)
                } else {
                    LatticeDohTransport::new(client, "localhost", "/dns-query").unwrap()
                }),
                timeout,
            );
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let mut session = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await
                    .unwrap();
                for _ in 0..2 {
                    let mut bytes = Vec::with_capacity(4096);
                    let body_start = loop {
                        if let Some(index) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            break index + 4;
                        }
                        assert!(bytes.len() < 4096);
                        bytes.reserve(4096);
                        assert_ne!(session.read_append(&mut bytes).await.unwrap(), 0);
                    };
                    let head = std::str::from_utf8(&bytes[..body_start]).unwrap();
                    let mut answer = if get {
                        // Independent wire vector: DNS id 0, RD, one IN A
                        // question for example.com; no padding or body.
                        assert_eq!(head.lines().next().unwrap(),
                            "GET /dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE HTTP/1.1");
                        assert!(head.contains("accept: application/dns-message\r\n"));
                        assert!(!head.contains("content-type:"));
                        assert!(!head.lines().any(|line| line.starts_with("content-length: ") && line != "content-length: 0"));
                        assert_eq!(bytes.len(), body_start);
                        let mut original = query();
                        original.header.id = 0;
                        original
                    } else {
                        assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
                        assert!(head.contains("content-type: application/dns-message\r\n"));
                        let length: usize = head.lines()
                            .find_map(|line| line.strip_prefix("content-length: ")).unwrap().parse().unwrap();
                        while bytes.len() < body_start + length {
                            bytes.reserve(4096);
                            assert_ne!(session.read_append(&mut bytes).await.unwrap(), 0);
                        }
                        Message::decode(&bytes[body_start..body_start + length]).unwrap()
                    };
                    assert_eq!(answer.header.id, 0);
                    answer.header.qr = true;
                    let body = answer.encode().unwrap();
                    let response_head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    write_all(&mut session, response_head.as_bytes()).await.unwrap();
                    write_all(&mut session, &body).await.unwrap();
                }
            };
            let request = query();
            let client = async {
                for _ in 0..2 {
                    let answer = backend.resolve(&request).await.unwrap();
                    validate_response(&request, &answer, IdCheck::Match).unwrap();
                }
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn native_dot_serves_another_client_while_a_handshake_is_pending_and_cancels_on_shutdown() {
    check_handshake_admission(2, Duration::from_secs(30), false);
}

#[test]
fn native_dot_handshake_timeout_releases_its_connection_slot() {
    check_handshake_admission(1, Duration::from_millis(500), true);
}

fn check_handshake_admission(
    slots: usize,
    handshake_timeout: Duration,
    expires_before_shutdown: bool,
) {
    use std::{io, sync::Mutex};

    use async_lattice::{
        io::{AsyncRead, AsyncWrite},
        runtime::oneshot,
    };
    use dns_lattice_model::SplitDnsPolicy;

    use crate::{
        engine::Resolver,
        server::{RequestHandler, TlsListenerTimeouts},
    };

    struct ObservedServer<H> {
        inner: H,
        first: Mutex<Option<oneshot::Sender<()>>>,
    }

    impl<R: AsyncRead, W: AsyncWrite, H: ServerHandshake<R, W>> ServerHandshake<R, W>
        for ObservedServer<H>
    {
        type Session = H::Session;

        async fn accept(&self, reader: R, writer: W) -> io::Result<Self::Session> {
            if let Some(first) = self.first.lock().unwrap().take() {
                first.send(()).unwrap();
            }
            self.inner.accept(reader, writer).await
        }
    }

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    let root_budget = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + root_budget, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (started, wait_for_start) = oneshot::channel();
            let handshake = ObservedServer {
                inner: RustlsServer::new(server_config),
                first: Mutex::new(Some(started)),
            };
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(SplitDnsPolicy::builder().build()).build(),
            ));
            let (done, stop) = oneshot::channel();
            let server = handler.serve_transport_tls_until(
                &listener,
                &handshake,
                &clock,
                NonZeroUsize::new(slots).unwrap(),
                TlsListenerTimeouts {
                    handshake: handshake_timeout,
                    io: root_budget,
                },
                async {
                    stop.await.unwrap();
                },
            );
            let clients = async {
                let (mut stalled_reader, _stalled_writer) =
                    TcpConnector::connect(&provider, address)
                        .await
                        .unwrap()
                        .split();
                wait_for_start.await.unwrap();
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut session = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(reader, writer)
                    .await
                    .unwrap();
                let request = query();
                write_frame(&mut session, &request.encode().unwrap())
                    .await
                    .unwrap();
                let mut frames = Frames::default();
                let answer = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                validate_response(&request, &answer, IdCheck::Match).unwrap();
                assert_eq!(answer.header.rcode, Rcode::ServFail);

                let mut bytes = Vec::with_capacity(256);
                if expires_before_shutdown {
                    // With only one slot the second authentication above can
                    // succeed only once the incomplete handshake has expired.
                    assert_eq!(stalled_reader.read_append(&mut bytes).await.unwrap(), 0);
                    done.send(()).unwrap();
                } else {
                    done.send(()).unwrap();
                    assert_eq!(stalled_reader.read_append(&mut bytes).await.unwrap(), 0);
                }
                assert!(bytes.is_empty());
            };
            let (serving, ()) = async_lattice::join!(server, clients);
            serving.unwrap();
        })
        .unwrap();
}

#[cfg(feature = "lattice-http")]
#[test]
fn native_doh_listener_serves_get_post_and_http_errors_on_tls() {
    use crate::{
        engine::Resolver,
        server::{DohHttp1Config, RequestHandler, TlsListenerTimeouts},
    };
    use async_lattice::runtime::oneshot;
    use dns_lattice_model::{RData, ResourceRecord, SplitDnsPolicy, UpstreamGroupId};
    use http_lattice::{
        http1::{Http1Client, TlsProvider},
        model::{Method, Request, RequestTarget},
        platform::HttpClient,
    };

    struct CountingHandshake<H>(H, std::sync::atomic::AtomicUsize);
    impl<
        R: async_lattice::io::AsyncRead,
        W: async_lattice::io::AsyncWrite,
        H: ServerHandshake<R, W>,
    > ServerHandshake<R, W> for CountingHandshake<H>
    {
        type Session = H::Session;

        async fn accept(&self, reader: R, writer: W) -> std::io::Result<Self::Session> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.0.accept(reader, writer).await
        }
    }

    struct Answer;
    #[async_trait]
    impl UpstreamBackend for Answer {
        async fn resolve(&self, query: &Message) -> Result<Message> {
            let mut answer = query.clone();
            answer.header.qr = true;
            answer.answers.push(ResourceRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::A,
                class: Class::In,
                ttl: 30,
                rdata: RData::A([192, 0, 2, 15].into()),
            });
            Ok(answer)
        }
    }

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (mut server_config, mut client_config) = configs();
    Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::get_mut(&mut client_config).unwrap().alpn_protocols = vec![b"http/1.1".to_vec()];
    let timeout = Duration::from_secs(3);
    let deadline = Instant::now() + timeout;
    runtime
        .block_on_until(deadline, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let handshake = CountingHandshake(RustlsServer::new(server_config), Default::default());
            let group = UpstreamGroupId::new("loopback");
            let policy = SplitDnsPolicy::builder()
                .default_group(group.clone())
                .build();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(policy).backend(group, Answer).build(),
            ));
            let config = DohHttp1Config {
                path: "/dns-query".into(),
                max_connections: NonZeroUsize::new(1).unwrap(),
                timeouts: TlsListenerTimeouts {
                    handshake: timeout,
                    io: timeout,
                },
            };
            let (done, stop) = oneshot::channel();
            let serve = handler.serve_transport_doh_http1_until(
                &listener,
                &handshake,
                &clock,
                &config,
                async {
                    stop.await.unwrap();
                },
            );
            let client = async {
                let http = Http1Client::new(
                    TlsProvider::new(
                        provider,
                        address,
                        RustlsClient::new(client_config, "localhost".try_into().unwrap()),
                    ),
                    clock.clone(),
                )
                .with_pool(
                    "localhost",
                    NonZeroUsize::new(1).unwrap(),
                    timeout,
                    timeout,
                );
                let mut wire_query = query();
                wire_query.header.id = 0;
                let post = wire_query.encode().unwrap();
                for (method, target, body, media, status) in [
                    (
                        "GET",
                        "/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE",
                        &[][..],
                        None,
                        200,
                    ),
                    (
                        "POST",
                        "/dns-query",
                        post.as_slice(),
                        Some("application/dns-message"),
                        200,
                    ),
                    ("GET", "/missing", &[][..], None, 404),
                    ("GET", "/dns-query", &[][..], None, 400),
                    (
                        "POST",
                        "/dns-query",
                        post.as_slice(),
                        Some("text/plain"),
                        415,
                    ),
                ] {
                    let mut request = Request::new(
                        Method::new(method).unwrap(),
                        RequestTarget::new(target).unwrap(),
                        body.to_vec(),
                    );
                    request
                        .headers
                        .insert("host", b"localhost".as_slice())
                        .unwrap();
                    if let Some(media) = media {
                        request
                            .headers
                            .insert("content-type", media.as_bytes())
                            .unwrap();
                    }
                    let response = http.execute(request, deadline, 512).await.unwrap();
                    assert_eq!(response.status.as_u16(), status);
                    if status == 200 {
                        assert_eq!(
                            response.headers.get("content-type"),
                            Some(b"application/dns-message".as_slice())
                        );
                        let answer = Message::decode(&response.body).unwrap();
                        validate_response(&wire_query, &answer, IdCheck::Match).unwrap();
                        assert_eq!(answer.answers[0].rdata, RData::A([192, 0, 2, 15].into()));
                    }
                }
                done.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(serve, client);
            result.unwrap();
            assert_eq!(handshake.1.load(std::sync::atomic::Ordering::Relaxed), 1);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_http2_sends_get_and_post_over_negotiated_h2() {
    use crate::upstream::{DohMethod, HttpBackend, LatticeDohTransport};
    use async_lattice::io::{AsyncRead, write_all};
    use http_lattice::{
        http1::TlsProvider,
        http2::{CLIENT_PREFACE, DEFAULT_MAX_FRAME_SIZE, Frame, Header, Kind, StreamId, hpack},
    };

    fn frame(out: &mut Vec<u8>, kind: Kind, flags: u8, id: u32, payload: &[u8]) {
        let header = Header::new(
            payload.len() as u32,
            kind,
            flags,
            StreamId::new(id).unwrap(),
        )
        .unwrap();
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(payload);
    }

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (mut server_config, mut client_config) = configs();
    Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    Arc::get_mut(&mut client_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    let timeout = Duration::from_secs(3);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let handshake = RustlsServer::new(server_config);
                for is_get in [true, false] {
                    let (reader, writer) = listener.accept().await.unwrap().split();
                    let mut tls = handshake.accept(reader, writer).await.unwrap();
                    let mut bytes = Vec::with_capacity(4096);
                    while bytes.len() < CLIENT_PREFACE.len() {
                        assert_ne!(tls.read_append(&mut bytes).await.unwrap(), 0);
                    }
                    assert_eq!(&bytes[..CLIENT_PREFACE.len()], CLIENT_PREFACE);
                    bytes.drain(..CLIENT_PREFACE.len());
                    let mut out = Vec::new();
                    frame(&mut out, Kind::SETTINGS, 0, 0, &[]);
                    frame(&mut out, Kind::SETTINGS, 1, 0, &[]);
                    write_all(&mut tls, &out).await.unwrap();

                    let mut decoder = hpack::Decoder::new(4096, 4096, 4096);
                    let mut body = Vec::new();
                    let mut saw_headers = false;
                    loop {
                        let Some((frame, remainder)) =
                            Frame::parse(&bytes, DEFAULT_MAX_FRAME_SIZE).unwrap()
                        else {
                            bytes.reserve(4096);
                            assert_ne!(tls.read_append(&mut bytes).await.unwrap(), 0);
                            continue;
                        };
                        let end = match frame.header().kind() {
                            Kind::HEADERS => {
                                let fields = decoder.decode(frame.payload()).unwrap();
                                let header = |name: &[u8]| {
                                    fields
                                        .iter()
                                        .find(|f| f.name.as_slice() == name)
                                        .map(|f| f.value.as_slice())
                                };
                                assert_eq!(header(b":scheme"), Some(b"https".as_slice()));
                                assert_eq!(
                                    header(b":method"),
                                    Some(if is_get {
                                        b"GET".as_slice()
                                    } else {
                                        b"POST".as_slice()
                                    })
                                );
                                assert_eq!(
                                    header(b":path"),
                                    Some(if is_get {
                                        b"/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
                                            .as_slice()
                                    } else {
                                        b"/dns-query".as_slice()
                                    })
                                );
                                saw_headers = true;
                                frame.header().has(1)
                            }
                            Kind::DATA => {
                                body.extend_from_slice(frame.payload());
                                frame.header().has(1)
                            }
                            _ => false,
                        };
                        let consumed = bytes.len() - remainder.len();
                        bytes.drain(..consumed);
                        if end {
                            break;
                        }
                    }
                    assert!(saw_headers);
                    let mut expected = query();
                    expected.header.id = 0;
                    if is_get {
                        assert!(body.is_empty());
                    } else {
                        assert_eq!(Message::decode(&body).unwrap(), expected);
                    }
                    expected.header.qr = true;
                    out.clear();
                    let fields = hpack::encode_fields(
                        [
                            (b":status".as_slice(), b"200".as_slice(), false),
                            (
                                b"content-type".as_slice(),
                                b"application/dns-message".as_slice(),
                                false,
                            ),
                        ]
                        .map(|(name, value, never_index)| {
                            hpack::FieldRef {
                                name,
                                value,
                                never_index,
                            }
                        }),
                        4096,
                    )
                    .unwrap();
                    frame(&mut out, Kind::HEADERS, 4, 1, &fields);
                    frame(&mut out, Kind::DATA, 1, 1, &expected.encode().unwrap());
                    write_all(&mut tls, &out).await.unwrap();
                }
            };
            let requester = async {
                for method in [DohMethod::Get, DohMethod::Post] {
                    let provider = TlsProvider::new(
                        provider.clone(),
                        address,
                        RustlsClient::new(
                            Arc::clone(&client_config),
                            "localhost".try_into().unwrap(),
                        ),
                    );
                    let transport = LatticeDohTransport::new_http2(
                        provider,
                        clock.clone(),
                        "localhost",
                        "/dns-query",
                    )
                    .unwrap()
                    .with_method(method);
                    let query = query();
                    let answer = HttpBackend::new(Arc::new(transport), timeout)
                        .resolve(&query)
                        .await
                        .unwrap();
                    validate_response(&query, &answer, IdCheck::Match).unwrap();
                }
            };
            async_lattice::join!(server, requester);
        })
        .unwrap();
}

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_http2_refuses_tls_without_h2_before_sending_a_request() {
    use crate::upstream::{HttpBackend, LatticeDohTransport};
    use async_lattice::io::AsyncRead;
    use http_lattice::{http1::TlsProvider, platform::HttpAlpn};

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(3);
    runtime.block_on_until(Instant::now() + timeout, async {
        let provider = NativeProvider::new(clock.reactor().clone());
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (rx, tx) = listener.accept().await.unwrap().split();
            let mut session = RustlsServer::new(server_config).accept(rx, tx).await.unwrap();
            let mut data = Vec::with_capacity(256);
            assert_eq!(
                session.read_append(&mut data).await.unwrap(),
                0,
                "peer sends an authenticated close, not an HTTP request",
            );
            assert!(data.is_empty());
        };
        let requester = async {
            let provider = TlsProvider::new(provider, address, RustlsClient::new(client_config, "localhost".try_into().unwrap()))
                .with_alpn(HttpAlpn::Http1);
            let backend = HttpBackend::new(Arc::new(LatticeDohTransport::new_http2(provider, clock.clone(), "localhost", "/dns-query").unwrap()), timeout);
            assert!(matches!(backend.resolve(&query()).await, Err(Error::Transport(reason)) if reason == "unexpected HTTP ALPN"));
        };
        async_lattice::join!(server, requester);
    }).unwrap();
}

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_http2_listener_serves_both_methods_through_tls() {
    use crate::{
        engine::Resolver,
        server::{NativeDohListenerSettings, RequestHandler, TlsListenerTimeouts},
        upstream::{DohMethod, HttpBackend, LatticeDohTransport},
    };
    use async_lattice::runtime::oneshot;
    use dns_lattice_model::{RData, ResourceRecord, SplitDnsPolicy, UpstreamGroupId};
    use http_lattice::http1::{Http1Client, TlsProvider};

    struct Answer;
    #[async_trait]
    impl UpstreamBackend for Answer {
        async fn resolve(&self, query: &Message) -> Result<Message> {
            let mut answer = query.clone();
            answer.header.qr = true;
            answer.answers.push(ResourceRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::A,
                class: Class::In,
                ttl: 30,
                rdata: RData::A([192, 0, 2, 19].into()),
            });
            Ok(answer)
        }
    }

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (mut server_config, mut client_config) = configs();
    Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    let missing_alpn = Arc::new((*client_config).clone());
    Arc::get_mut(&mut client_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    let deadline = Instant::now() + Duration::from_secs(5);
    let timeout = Duration::from_secs(2);
    runtime
        .block_on_until(deadline, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let handshake = RustlsServer::new(server_config);
            let group = UpstreamGroupId::new("loopback-h2");
            let policy = SplitDnsPolicy::builder()
                .default_group(group.clone())
                .build();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(policy).backend(group, Answer).build(),
            ));
            let config = NativeDohListenerSettings {
                path: "/test-dns".into(),
                max_connections: NonZeroUsize::new(1).unwrap(),
                timeouts: TlsListenerTimeouts {
                    handshake: timeout,
                    io: timeout,
                },
            };
            let (done, stop) = oneshot::channel();
            let serve = handler.serve_transport_doh_http2_until(
                &listener,
                &handshake,
                &clock,
                &config,
                async {
                    stop.await.unwrap();
                },
            );
            let requester = async {
                // A TLS peer without ALPN can authenticate, but this listener
                // must not serve its HTTP/1.1 request or kill the accept loop.
                let http1 = Http1Client::new(
                    TlsProvider::new(
                        provider.clone(),
                        address,
                        RustlsClient::new(missing_alpn, "localhost".try_into().unwrap()),
                    ),
                    clock.clone(),
                );
                let incompatible =
                    LatticeDohTransport::new(http1, "localhost", "/test-dns").unwrap();
                assert!(matches!(
                    HttpBackend::new(Arc::new(incompatible), timeout)
                        .resolve(&query())
                        .await,
                    Err(Error::Transport(_))
                ));

                for method in [DohMethod::Get, DohMethod::Post] {
                    let https = TlsProvider::new(
                        provider.clone(),
                        address,
                        RustlsClient::new(
                            Arc::clone(&client_config),
                            "localhost".try_into().unwrap(),
                        ),
                    );
                    let transport = LatticeDohTransport::new_http2(
                        https,
                        clock.clone(),
                        "localhost",
                        "/test-dns",
                    )
                    .unwrap()
                    .with_method(method);
                    let mut request = query();
                    request.header.id += u16::from(method == DohMethod::Post);
                    let answer = HttpBackend::new(Arc::new(transport), timeout)
                        .resolve(&request)
                        .await
                        .unwrap();
                    validate_response(&request, &answer, IdCheck::Match).unwrap();
                    assert_eq!(answer.answers[0].rdata, RData::A([192, 0, 2, 19].into()));
                }
                done.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(serve, requester);
            result.unwrap();
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_http2_preface_timeout_releases_its_connection_slot() {
    use async_lattice::runtime::oneshot;
    use dns_lattice_model::SplitDnsPolicy;
    use http_lattice::http1::TlsProvider;

    use crate::{
        engine::Resolver,
        server::{NativeDohListenerSettings, RequestHandler, TlsListenerTimeouts},
        upstream::{HttpBackend, LatticeDohTransport},
    };

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (mut server_config, mut client_config) = configs();
    Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    Arc::get_mut(&mut client_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    let deadline = Instant::now() + Duration::from_secs(8);
    runtime
        .block_on_until(deadline, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let handshake = RustlsServer::new(server_config);
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(SplitDnsPolicy::builder().build()).build(),
            ));
            let config = NativeDohListenerSettings {
                path: "/dns-query".into(),
                max_connections: NonZeroUsize::new(1).unwrap(),
                timeouts: TlsListenerTimeouts {
                    handshake: Duration::from_secs(2),
                    io: Duration::from_millis(400),
                },
            };
            let (done, stop) = oneshot::channel();
            let serve = handler.serve_transport_doh_http2_until(
                &listener,
                &handshake,
                &clock,
                &config,
                async {
                    stop.await.unwrap();
                },
            );
            let client = async {
                let client_handshake = || {
                    RustlsClient::new(Arc::clone(&client_config), "localhost".try_into().unwrap())
                };
                let (rx, tx) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let stalled = client_handshake().connect(rx, tx).await.unwrap();
                // The first authenticated TLS peer sends no HTTP/2 preface.
                // With a single server slot, this request requires expiry of the first.
                let tls = TlsProvider::new(provider, address, client_handshake());
                let transport =
                    LatticeDohTransport::new_http2(tls, clock.clone(), "localhost", "/dns-query")
                        .unwrap();
                let request = query();
                let answer = HttpBackend::new(Arc::new(transport), Duration::from_secs(3))
                    .resolve(&request)
                    .await
                    .unwrap();
                validate_response(&request, &answer, IdCheck::Match).unwrap();
                assert_eq!(answer.header.rcode, Rcode::ServFail);
                drop(stalled);
                done.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(serve, client);
            result.unwrap();
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

mod handshake;

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_distinguishes_certificate_failure_from_transport_closure() {
    for close_before_tls in [false, true] {
        assert_native_doh_error_origin(close_before_tls);
    }
}

#[cfg(feature = "lattice-http2")]
fn assert_native_doh_error_origin(close_before_tls: bool) {
    use crate::upstream::{HttpBackend, LatticeDohTransport};
    use async_lattice::io::AsyncRead;
    use http_lattice::http1::{Http1Client, TlsProvider};

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (server_config, _) = configs();
    let (_, client_config) = configs();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                for _ in 0..3 {
                    let (mut reader, writer) = listener.accept().await.unwrap().split();
                    if close_before_tls {
                        let mut bytes = Vec::with_capacity(4096);
                        assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
                        drop((reader, writer));
                    } else {
                        assert!(
                            RustlsServer::new(Arc::clone(&server_config))
                                .accept(reader, writer)
                                .await
                                .is_err()
                        );
                    }
                }
            };
            let requester = async {
                for (http2, pooled) in [(false, false), (false, true), (true, false)] {
                    let tls = TlsProvider::new(
                        provider.clone(),
                        address,
                        RustlsClient::new(
                            Arc::clone(&client_config),
                            "localhost".try_into().unwrap(),
                        ),
                    );
                    let transport = if http2 {
                        LatticeDohTransport::new_http2(
                            tls,
                            clock.clone(),
                            "localhost",
                            "/dns-query",
                        )
                    } else {
                        let client = Http1Client::new(tls, clock.clone());
                        let client = if pooled {
                            client.with_pool(
                                "localhost",
                                NonZeroUsize::new(1).unwrap(),
                                Duration::from_secs(30),
                                Duration::from_secs(60),
                            )
                        } else {
                            client
                        };
                        LatticeDohTransport::new(client, "localhost", "/dns-query")
                    }
                    .unwrap();
                    let result = HttpBackend::new(Arc::new(transport), timeout)
                        .resolve(&query())
                        .await;
                    let valid = if close_before_tls {
                        matches!(result, Err(Error::Transport(_)))
                    } else {
                        matches!(result, Err(Error::Tls(_)))
                    };
                    assert!(
                        valid,
                        "http2={http2}, pool={pooled}, closure={close_before_tls}: {result:?}"
                    );
                }
            };
            async_lattice::join!(server, requester);
        })
        .unwrap();
}

#[cfg(feature = "lattice-http2")]
mod secure_composition;

mod listener_deadline;

#[cfg(feature = "lattice-http")]
mod doh_http1_cancel;

#[test]
fn native_dot_pool_wait_consumes_exchange_deadline() {
    check_abandoned_dot_exchange(false);
}

#[test]
fn native_dot_pool_cancellation_discards_authenticated_session() {
    check_abandoned_dot_exchange(true);
}

fn check_abandoned_dot_exchange(cancel: bool) {
    use std::{future::poll_fn, task::Poll};

    use async_lattice::runtime::oneshot;
    use futures_util::future::{Either, select};

    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let provider = NativeProvider::new(handle.reactor().clone());
    let clock = Arc::new(crate::test_runtime::ManualExecutor::new(handle));
    let (server_config, client_config) = configs();
    let connect_budget = Duration::from_secs(1);
    let read_budget = Duration::from_secs(4);
    let queue_wait = Duration::from_secs(3);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTlsBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: connect_budget,
                read_timeout: read_budget,
            },
            provider,
            RustlsClient::new(client_config, "localhost".try_into().unwrap()),
            Arc::clone(&clock),
        )
        .with_sequential_pool(
            NonZeroUsize::MIN,
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        let first = query();
        let mut second = first.clone();
        second.header.id += 1;
        second.questions[0].name = Name::from_ascii("queued.example").unwrap();
        let mut third = first.clone();
        third.header.id += 2;
        third.questions[0].name = Name::from_ascii("fresh.example").unwrap();

        let (first_seen, wait_first) = oneshot::channel();
        let (release_first, wait_release) = oneshot::channel();
        let (second_seen, wait_second) = oneshot::channel();

        let peer = async {
            let tls = RustlsServer::new(server_config);
            {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let mut session = tls.accept(reader, writer).await.unwrap();
                let mut frames = Frames::default();
                let mut answer = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                assert_eq!(answer, first);
                first_seen.send(()).unwrap();
                wait_release.await.unwrap();
                answer.header.qr = true;
                write_frame(&mut session, &answer.encode().unwrap())
                    .await
                    .unwrap();

                let request = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                assert_eq!(
                    request, second,
                    "the queued request reuses the first TLS session"
                );
                if cancel {
                    second_seen.send(()).unwrap();
                } else {
                    clock.advance(connect_budget + read_budget - queue_wait);
                }
                // The peer never responds to the abandoned request. The
                // client must close this session without replaying it.
                assert!(matches!(
                    frames.next(&mut session).await,
                    Err(Error::Transport(_))
                ));
            }

            let (reader, writer) = listener.accept().await.unwrap().split();
            let mut session = tls.accept(reader, writer).await.unwrap();
            let mut frames = Frames::default();
            let mut answer = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
            assert_eq!(
                answer, third,
                "only the fresh request reaches the new session"
            );
            answer.header.qr = true;
            write_frame(&mut session, &answer.encode().unwrap())
                .await
                .unwrap();
        };
        let first_client = async {
            let mut expected = first.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&first).await.unwrap(), expected);
        };
        let queued_client = async {
            wait_first.await.unwrap();
            let start = clock.now();
            let mut pending = backend.resolve(&second);
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            clock.advance(queue_wait);
            release_first.send(()).unwrap();

            if cancel {
                match select(pending, wait_second).await {
                    Either::Right((Ok(()), request)) => drop(request),
                    _ => panic!("the queued request must still be waiting for its answer"),
                }
                assert_eq!(clock.now() - start, queue_wait);
            } else {
                assert_eq!(pending.await.unwrap_err(), Error::Timeout);
                assert_eq!(clock.now() - start, connect_budget + read_budget);
            }
            let mut expected = third.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&third).await.unwrap(), expected);
        };
        async_lattice::join!(peer, async {
            async_lattice::join!(first_client, queued_client);
        });
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
