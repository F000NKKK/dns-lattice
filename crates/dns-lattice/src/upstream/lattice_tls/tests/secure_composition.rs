//! Native encrypted listeners sharing one resolver and cache.

use std::{
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_lattice::{native::RuntimeHandle, runtime::oneshot};
use dns_lattice_model::{RData, ResourceRecord, SplitDnsPolicy, UpstreamGroupId};
use http_lattice::http1::{Http1Client, TlsProvider};

use crate::{
    engine::Resolver,
    server::{NativeDohListenerSettings, RequestHandler, TlsListenerTimeouts},
    upstream::{DohMethod, HttpBackend, LatticeDohTransport},
};

use super::*;

#[derive(Clone, Copy)]
enum DohVersion {
    Http1,
    Http2,
}

impl DohVersion {
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Http1 => b"http/1.1",
            Self::Http2 => b"h2",
        }
    }
}

struct PendingDot {
    started: Mutex<Option<oneshot::Sender<()>>>,
    dropped: Arc<AtomicUsize>,
    answers: Arc<AtomicUsize>,
    wait_for: Name,
}

struct DropCounter<'a>(&'a AtomicUsize);

impl Drop for DropCounter<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl UpstreamBackend for PendingDot {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if query.questions[0].name == self.wait_for {
            let _guard = DropCounter(&self.dropped);
            if let Some(started) = self.started.lock().unwrap().take() {
                started.send(()).unwrap();
            }
            return std::future::pending().await;
        }
        self.answers.fetch_add(1, Ordering::SeqCst);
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

fn doh_client(
    provider: &NativeProvider,
    clock: &RuntimeHandle,
    address: SocketAddr,
    config: &Arc<ClientConfig>,
    method: DohMethod,
    timeout: Duration,
    version: DohVersion,
) -> HttpBackend {
    let tls = TlsProvider::new(
        provider.clone(),
        address,
        RustlsClient::new(Arc::clone(config), "localhost".try_into().unwrap()),
    );
    let transport = match version {
        DohVersion::Http1 => LatticeDohTransport::new(
            Http1Client::new(tls, clock.clone()),
            "localhost",
            "/dns-query",
        ),
        DohVersion::Http2 => {
            LatticeDohTransport::new_http2(tls, clock.clone(), "localhost", "/dns-query")
        }
    }
    .unwrap()
    .with_method(method);
    HttpBackend::new(Arc::new(transport), timeout)
}

fn secure_handler(backend: PendingDot) -> RequestHandler {
    let group = UpstreamGroupId::new("secure-composition");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    RequestHandler::new(Arc::new(
        Resolver::builder(policy).backend(group, backend).build(),
    ))
}

struct SecureRequester<'a> {
    provider: &'a NativeProvider,
    clock: &'a RuntimeHandle,
    dot_addr: SocketAddr,
    doh_addr: SocketAddr,
    dot_client: Arc<ClientConfig>,
    doh_config: Arc<ClientConfig>,
    version: DohVersion,
    pending: Message,
    timeout: Duration,
    observed: oneshot::Receiver<()>,
    dropped: Arc<AtomicUsize>,
    answers: Arc<AtomicUsize>,
    stop_dot: oneshot::Sender<()>,
    observe_dot_finished: oneshot::Receiver<()>,
    stop_doh: oneshot::Sender<()>,
}

impl SecureRequester<'_> {
    async fn run(self) {
        let (reader, writer) = TcpConnector::connect(self.provider, self.dot_addr)
            .await
            .unwrap()
            .split();
        let mut session = RustlsClient::new(
            Arc::clone(&self.dot_client),
            "localhost".try_into().unwrap(),
        )
        .connect(reader, writer)
        .await
        .unwrap();
        let mut first = query();
        write_frame(&mut session, &first.encode().unwrap())
            .await
            .unwrap();
        let mut frames = Frames::default();
        let received = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
        validate_response(&first, &received, IdCheck::Match).unwrap();
        assert_eq!(self.answers.load(Ordering::SeqCst), 1);

        write_frame(&mut session, &self.pending.encode().unwrap())
            .await
            .unwrap();
        self.observed.await.unwrap();
        first.header.id += 1;
        let before = doh_client(
            self.provider,
            self.clock,
            self.doh_addr,
            &self.doh_config,
            DohMethod::Get,
            self.timeout,
            self.version,
        )
        .resolve(&first)
        .await
        .unwrap();
        validate_response(&first, &before, IdCheck::Match).unwrap();
        assert_eq!(before.answers[0].rdata, received.answers[0].rdata);
        assert_eq!(self.answers.load(Ordering::SeqCst), 1);
        assert_eq!(self.dropped.load(Ordering::SeqCst), 0);

        self.stop_dot.send(()).unwrap();
        self.observe_dot_finished.await.unwrap();
        assert_eq!(self.dropped.load(Ordering::SeqCst), 1);
        first.header.id += 1;
        let after = doh_client(
            self.provider,
            self.clock,
            self.doh_addr,
            &self.doh_config,
            DohMethod::Post,
            self.timeout,
            self.version,
        )
        .resolve(&first)
        .await
        .unwrap();
        validate_response(&first, &after, IdCheck::Match).unwrap();
        assert_eq!(after.answers[0].rdata, received.answers[0].rdata);
        assert_eq!(self.answers.load(Ordering::SeqCst), 1);

        let mut uncached = first;
        uncached.header.id += 1;
        uncached.questions[0].name = Name::from_ascii("fresh.example").unwrap();
        let fresh = doh_client(
            self.provider,
            self.clock,
            self.doh_addr,
            &self.doh_config,
            DohMethod::Post,
            self.timeout,
            self.version,
        )
        .resolve(&uncached)
        .await
        .unwrap();
        validate_response(&uncached, &fresh, IdCheck::Match).unwrap();
        assert_eq!(fresh.answers[0].name, uncached.questions[0].name);
        assert_eq!(fresh.answers[0].rdata, received.answers[0].rdata);
        assert_eq!(self.answers.load(Ordering::SeqCst), 2);
        self.stop_doh.send(()).unwrap();
    }
}

#[test]
fn shared_secure_handler_preserves_doh_http1_and_cache_after_dot_stops() {
    assert_shared_secure_handler_survives_dot_shutdown(DohVersion::Http1);
}

#[test]
fn shared_secure_handler_preserves_doh_http2_and_cache_after_dot_stops() {
    assert_shared_secure_handler_survives_dot_shutdown(DohVersion::Http2);
}

fn assert_shared_secure_handler_survives_dot_shutdown(version: DohVersion) {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let timeout = Duration::from_secs(3);
    let (dot_server, dot_client) = configs();
    let mut doh_server = (*dot_server).clone();
    doh_server.alpn_protocols = vec![version.alpn().to_vec()];
    let mut doh_config = (*dot_client).clone();
    doh_config.alpn_protocols = vec![version.alpn().to_vec()];
    let doh_config = Arc::new(doh_config);

    runtime
        .block_on_until(Instant::now() + Duration::from_secs(8), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let target = "127.0.0.1:0".parse().unwrap();
            let dot = TcpBind::bind(&provider, target).await.unwrap();
            let doh = TcpBind::bind(&provider, target).await.unwrap();
            let dot_server = RustlsServer::new(dot_server);
            let doh_server = RustlsServer::new(Arc::new(doh_server));
            let (started, observed) = oneshot::channel();
            let dropped = Arc::new(AtomicUsize::new(0));
            let answers = Arc::new(AtomicUsize::new(0));
            let mut pending = query();
            pending.questions[0].name = Name::from_ascii("pending.example").unwrap();
            let shared = secure_handler(PendingDot {
                started: Mutex::new(Some(started)),
                dropped: Arc::clone(&dropped),
                answers: Arc::clone(&answers),
                wait_for: pending.questions[0].name.clone(),
            });
            let timeouts = TlsListenerTimeouts {
                handshake: timeout,
                io: timeout,
            };
            let settings = NativeDohListenerSettings {
                path: "/dns-query".into(),
                max_connections: NonZeroUsize::MIN,
                timeouts,
            };
            let (stop_dot, wait_dot) = oneshot::channel();
            let (dot_finished, observe_dot_finished) = oneshot::channel();
            let (stop_doh, wait_doh) = oneshot::channel();
            let dot_task = async {
                shared
                    .serve_transport_tls_until(
                        &dot,
                        &dot_server,
                        &clock,
                        NonZeroUsize::MIN,
                        TlsListenerTimeouts {
                            handshake: timeout,
                            io: Duration::from_secs(30),
                        },
                        async {
                            wait_dot.await.unwrap();
                        },
                    )
                    .await
                    .unwrap();
                dot_finished.send(()).unwrap();
            };
            let doh_task = async {
                let shutdown = async { wait_doh.await.unwrap() };
                match version {
                    DohVersion::Http1 => {
                        shared
                            .serve_transport_doh_http1_until(
                                &doh,
                                &doh_server,
                                &clock,
                                &settings,
                                shutdown,
                            )
                            .await
                    }
                    DohVersion::Http2 => {
                        shared
                            .serve_transport_doh_http2_until(
                                &doh,
                                &doh_server,
                                &clock,
                                &settings,
                                shutdown,
                            )
                            .await
                    }
                }
            };
            let client = SecureRequester {
                provider: &provider,
                clock: &clock,
                dot_addr: dot.local_addr().unwrap(),
                doh_addr: doh.local_addr().unwrap(),
                dot_client,
                doh_config,
                version,
                pending,
                timeout,
                observed,
                dropped,
                answers,
                stop_dot,
                observe_dot_finished,
                stop_doh,
            }
            .run();
            let (((), https), ()) =
                async_lattice::join!(async { async_lattice::join!(dot_task, doh_task) }, client);
            https.unwrap();
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
