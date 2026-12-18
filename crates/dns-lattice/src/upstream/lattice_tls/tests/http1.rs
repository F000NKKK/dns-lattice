use super::*;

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
                for trailing in [false, true, false] {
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
                    let mut body = answer.encode().unwrap();
                    if trailing {
                        body.push(0);
                    }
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
                for trailing in [false, true, false] {
                    let answer = backend.resolve(&request).await;
                    if trailing {
                        assert!(matches!(answer, Err(Error::Transport(_))), "{answer:?}");
                    } else {
                        validate_response(&request, &answer.unwrap(), IdCheck::Match).unwrap();
                    }
                }
            };
            async_lattice::join!(server, client);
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
                let mut trailing = post.clone();
                trailing.push(0);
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
                    (
                        "GET",
                        "/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAEA",
                        &[][..],
                        None,
                        400,
                    ),
                    (
                        "POST",
                        "/dns-query",
                        trailing.as_slice(),
                        Some("application/dns-message"),
                        400,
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
