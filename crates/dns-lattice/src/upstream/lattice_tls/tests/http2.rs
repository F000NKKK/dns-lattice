use super::*;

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
            let exchanges = [
                (DohMethod::Get, false),
                (DohMethod::Post, true),
                (DohMethod::Post, false),
            ];
            let server = async {
                let handshake = RustlsServer::new(server_config);
                for (method, trailing) in exchanges {
                    let is_get = method == DohMethod::Get;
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
                    let mut response = expected.encode().unwrap();
                    if trailing {
                        response.push(0);
                    }
                    frame(&mut out, Kind::DATA, 1, 1, &response);
                    write_all(&mut tls, &out).await.unwrap();
                }
            };
            let requester = async {
                for (method, trailing) in exchanges {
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
                        .await;
                    if trailing {
                        assert!(matches!(answer, Err(Error::Transport(_))), "{answer:?}");
                    } else {
                        validate_response(&query, &answer.unwrap(), IdCheck::Match).unwrap();
                    }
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
