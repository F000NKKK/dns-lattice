//! Exercise the real encrypted accept loop and connection quota on loopback.

use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use async_lattice::runtime::oneshot;
use dns_lattice_model::{SplitDnsPolicy, UpstreamGroupId};

use crate::{
    engine::Resolver,
    server::{RequestHandler, TlsListenerTimeouts},
};

use super::*;

struct StalledQuery {
    name: Name,
    started: Mutex<Option<oneshot::Sender<()>>>,
    dropped: Arc<AtomicUsize>,
}

struct DropCounter<'a>(&'a AtomicUsize);

impl Drop for DropCounter<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl UpstreamBackend for StalledQuery {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if query.questions[0].name == self.name {
            let _guard = DropCounter(&self.dropped);
            if let Some(started) = self.started.lock().unwrap().take() {
                started.send(()).unwrap();
            }
            return std::future::pending().await;
        }
        let mut answer = query.clone();
        answer.header.qr = true;
        Ok(answer)
    }
}

#[test]
fn native_dot_resolution_timeout_releases_its_connection_slot() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let (server_config, client_config) = configs();
    let fixture_budget = Duration::from_secs(5);
    let timeouts = TlsListenerTimeouts {
        handshake: Duration::from_secs(2),
        io: Duration::from_millis(500),
    };
    runtime
        .block_on_until(Instant::now() + fixture_budget, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (started, observed) = oneshot::channel();
            let dropped = Arc::new(AtomicUsize::new(0));
            let mut stalled = query();
            stalled.questions[0].name = Name::from_ascii("pending.example").unwrap();
            let group = UpstreamGroupId::new("listener-deadline");
            let policy = SplitDnsPolicy::builder()
                .default_group(group.clone())
                .build();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(policy)
                    .backend(
                        group,
                        StalledQuery {
                            name: stalled.questions[0].name.clone(),
                            started: Mutex::new(Some(started)),
                            dropped: Arc::clone(&dropped),
                        },
                    )
                    .build(),
            ));
            let server = RustlsServer::new(server_config);
            let (stop, wait) = oneshot::channel();
            let serve = handler.serve_transport_tls_until(
                &listener,
                &server,
                clock.as_ref(),
                NonZeroUsize::MIN,
                timeouts,
                async {
                    wait.await.unwrap();
                },
            );
            let client = async {
                let (reader, writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut first =
                    RustlsClient::new(Arc::clone(&client_config), "localhost".try_into().unwrap())
                        .connect(reader, writer)
                        .await
                        .unwrap();
                write_frame(&mut first, &stalled.encode().unwrap())
                    .await
                    .unwrap();
                observed.await.unwrap();
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                let next = TransportTlsBackend::new(
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: Duration::from_secs(2),
                        read_timeout: Duration::from_secs(2),
                    },
                    provider,
                    RustlsClient::new(client_config, "localhost".try_into().unwrap()),
                    Arc::clone(&clock),
                );
                let mut query = query();
                query.header.id += 1;
                let response = next
                    .resolve(&query)
                    .await
                    .expect("the first resolver must release the only slot");
                validate_response(&query, &response, IdCheck::Match).unwrap();
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
                drop(first);
                stop.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(serve, client);
            result.unwrap();
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[cfg(feature = "lattice-http")]
#[derive(Clone, Copy)]
enum DohVersion {
    Http1,
    #[cfg(feature = "lattice-http2")]
    Http2,
}

#[cfg(feature = "lattice-http")]
#[test]
fn native_doh_http1_resolution_timeout_releases_its_connection_slot() {
    check_doh_deadline(DohVersion::Http1, false);
}

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_http2_resolution_timeout_releases_its_connection_slot() {
    check_doh_deadline(DohVersion::Http2, false);
}

#[cfg(feature = "lattice-http2")]
#[test]
fn native_doh_http2_client_deadline_preserves_the_next_query() {
    check_doh_deadline(DohVersion::Http2, true);
}

#[cfg(feature = "lattice-http")]
fn check_doh_deadline(version: DohVersion, client_expires_first: bool) {
    use crate::{
        server::NativeDohListenerSettings,
        upstream::{DohMethod, HttpBackend, LatticeDohTransport},
    };
    use http_lattice::http1::{Http1Client, TlsProvider};

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let client_clock = crate::test_runtime::ManualExecutor::new(clock.clone());
    let client_budget = Duration::from_secs(30);
    let (mut server_config, mut client_config) = configs();
    let alpn = match version {
        DohVersion::Http1 => b"http/1.1".as_slice(),
        #[cfg(feature = "lattice-http2")]
        DohVersion::Http2 => b"h2".as_slice(),
    };
    Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![alpn.to_vec()];
    Arc::get_mut(&mut client_config).unwrap().alpn_protocols = vec![alpn.to_vec()];
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(8), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (started, observed) = oneshot::channel();
            let dropped = Arc::new(AtomicUsize::new(0));
            let mut stalled = query();
            stalled.questions[0].name = Name::from_ascii("pending.example").unwrap();
            let group = UpstreamGroupId::new("doh-listener-deadline");
            let policy = SplitDnsPolicy::builder()
                .default_group(group.clone())
                .build();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(policy)
                    .backend(
                        group,
                        StalledQuery {
                            name: stalled.questions[0].name.clone(),
                            started: Mutex::new(Some(started)),
                            dropped: Arc::clone(&dropped),
                        },
                    )
                    .build(),
            ));
            let server = RustlsServer::new(server_config);
            let settings = NativeDohListenerSettings {
                path: "/dns-query".into(),
                max_connections: if client_expires_first {
                    NonZeroUsize::new(2).unwrap()
                } else {
                    NonZeroUsize::MIN
                },
                timeouts: TlsListenerTimeouts {
                    handshake: Duration::from_secs(2),
                    io: if client_expires_first {
                        Duration::from_secs(5)
                    } else {
                        Duration::from_millis(750)
                    },
                },
            };
            let (stop, wait) = oneshot::channel();
            let serve = async {
                let shutdown = async { wait.await.unwrap() };
                match version {
                    DohVersion::Http1 => {
                        handler
                            .serve_transport_doh_http1_until(
                                &listener, &server, &clock, &settings, shutdown,
                            )
                            .await
                    }
                    #[cfg(feature = "lattice-http2")]
                    DohVersion::Http2 => {
                        handler
                            .serve_transport_doh_http2_until(
                                &listener, &server, &clock, &settings, shutdown,
                            )
                            .await
                    }
                }
            };
            let client = |method| {
                let tls = TlsProvider::new(
                    provider.clone(),
                    address,
                    RustlsClient::new(Arc::clone(&client_config), "localhost".try_into().unwrap()),
                );
                let transport = match version {
                    DohVersion::Http1 => LatticeDohTransport::new(
                        Http1Client::new(tls, client_clock.clone()),
                        "localhost",
                        "/dns-query",
                    ),
                    #[cfg(feature = "lattice-http2")]
                    DohVersion::Http2 => LatticeDohTransport::new_http2(
                        tls,
                        client_clock.clone(),
                        "localhost",
                        "/dns-query",
                    ),
                }
                .unwrap()
                .with_method(method);
                HttpBackend::new(Arc::new(transport), client_budget)
            };
            let first = client(DohMethod::Post);
            let next = client(DohMethod::Get);
            let successor = || async {
                let request = query();
                let response = next
                    .resolve(&request)
                    .await
                    .expect("the stalled query must not prevent the next DoH response");
                validate_response(&request, &response, IdCheck::Match).unwrap();
                assert_eq!(response.header.rcode, Rcode::NoError);
            };
            let requests = async {
                let on_stall = async {
                    observed.await.unwrap();
                    assert_eq!(dropped.load(Ordering::SeqCst), 0);
                    if client_expires_first {
                        client_clock.advance(client_budget);
                    } else {
                        successor().await;
                        assert_eq!(dropped.load(Ordering::SeqCst), 1);
                    }
                };
                let (failed, ()) = async_lattice::join!(first.resolve(&stalled), on_stall);
                if client_expires_first {
                    assert_eq!(failed.unwrap_err(), Error::Timeout);
                    successor().await;
                } else {
                    assert!(failed.is_err(), "the expired request must not get a reply");
                }
                stop.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(serve, requests);
            result.unwrap();
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
