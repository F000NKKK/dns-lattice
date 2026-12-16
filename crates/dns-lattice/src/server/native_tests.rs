use std::{
    future::pending,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_lattice::{
    io::write_all,
    native::Runtime,
    runtime::{oneshot, timer::Clock},
};
use async_trait::async_trait;
use dns_lattice_core::Result;
use dns_lattice_model::{
    Class, Edns, EdnsOption, Header, Message, Name, Opcode, Question, Rcode, RecordType,
    SplitDnsPolicy, UpstreamGroupId,
};
use event_listener::Event;
use transport_lattice::{
    NativeProvider,
    platform::{ConnectedUdpSocket, TcpBind, TcpConnection, TcpConnector, TcpListener, UdpConnect},
};

use super::{RequestHandler, TransportDatagramListener};
use crate::{
    engine::Resolver,
    observability::{CacheEvent, ObservabilitySink, ObserveEvent},
    test_runtime,
    upstream::{UpstreamBackend, encode_frame},
};

fn query(id: u16, name: &str) -> Message {
    Message {
        header: Header {
            id,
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
            name: Name::from_ascii(name).unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    }
}

fn handler(backend: impl UpstreamBackend + 'static) -> RequestHandler {
    let group = UpstreamGroupId::new("loopback");
    RequestHandler::new(Arc::new(
        Resolver::builder(
            SplitDnsPolicy::builder()
                .default_group(group.clone())
                .build(),
        )
        .backend(group, backend)
        .build(),
    ))
}

struct BothStarted {
    count: AtomicUsize,
    second: Event,
}

#[async_trait]
impl UpstreamBackend for BothStarted {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let notified = self.second.listen();
        if self.count.fetch_add(1, Ordering::SeqCst) == 0 {
            notified.await;
        } else {
            self.second.notify(usize::MAX);
        }
        let mut answer = query.clone();
        answer.header.qr = true;
        Ok(answer)
    }
}

#[test]
fn native_udp_listener_preserves_both_queries_when_receive_buffer_is_reused() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    test_runtime::drive(&mut runtime, async {
        let provider = NativeProvider::new(clock.reactor().clone());
        let target = "127.0.0.1:0".parse().unwrap();
        let listener = TransportDatagramListener::bind(&provider, target)
            .await
            .unwrap();
        let client = UdpConnect::connect(&provider, target, listener.local_addr().unwrap())
            .await
            .unwrap();
        let handler = handler(BothStarted {
            count: AtomicUsize::new(0),
            second: Event::new(),
        });
        let (stop, wait) = oneshot::channel();
        let serve =
            handler.serve_datagrams_until(&listener, NonZeroUsize::new(2).unwrap(), async {
                wait.await.unwrap();
            });
        let requests = async {
            for (id, name) in [(21, "first.example"), (22, "second.example")] {
                if id == 22 {
                    client.send(&[0; 3]).await.unwrap();
                }
                client
                    .send(&query(id, name).encode().unwrap())
                    .await
                    .unwrap();
            }
            let mut responses = Vec::new();
            for _ in 0..2 {
                let mut bytes = [0; 512];
                let received = client.recv(&mut bytes).await.unwrap();
                assert!(!received.truncated);
                let response = Message::decode(&bytes[..received.len]).unwrap();
                assert!(response.header.qr);
                assert_eq!(response.header.rcode, Rcode::NoError);
                responses.push((response.header.id, response.questions));
            }
            responses.sort_unstable_by_key(|(id, _)| *id);
            assert_eq!(
                responses,
                [
                    (21, query(21, "first.example").questions),
                    (22, query(22, "second.example").questions),
                ]
            );
            stop.send(()).unwrap();
        };
        let (result, ()) = async_lattice::join!(serve, requests);
        result.unwrap();
    });
}

struct ExtendedReply {
    calls: Arc<AtomicUsize>,
    started: Arc<Event>,
    follower: Arc<Event>,
}

#[async_trait]
impl UpstreamBackend for ExtendedReply {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let follower = self.follower.listen();
            self.started.notify(1);
            follower.await;
        }
        let mut response = query.clone();
        response.header.qr = true;
        let mut edns = Edns::new(4096);
        edns.set_extended_rcode(1)
            .push_option(EdnsOption::new(10, vec![0xA5; 16]).unwrap());
        response.set_edns(Some(edns));
        Ok(response)
    }
}

struct FollowerAdmitted(Arc<Event>);

impl ObservabilitySink for FollowerAdmitted {
    fn record(&self, _: &ObserveEvent) {}

    fn record_cache(&self, event: &CacheEvent) {
        if matches!(event, CacheEvent::Coalesced { .. }) {
            self.0.notify(1);
        }
    }
}

#[test]
fn native_udp_coalescing_preserves_extended_rcode_and_keeps_cookies_per_request() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    test_runtime::drive(&mut runtime, async {
        let provider = NativeProvider::new(clock.reactor().clone());
        let target = "127.0.0.1:0".parse().unwrap();
        let listener = TransportDatagramListener::bind(&provider, target)
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let first = UdpConnect::connect(&provider, target, address)
            .await
            .unwrap();
        let second = UdpConnect::connect(&provider, target, address)
            .await
            .unwrap();
        let group = UpstreamGroupId::new("loopback");
        let (calls, started, follower) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Event::new()),
            Arc::new(Event::new()),
        );
        let resolver = Arc::new(
            Resolver::builder(
                SplitDnsPolicy::builder()
                    .default_group(group.clone())
                    .build(),
            )
            .backend(
                group,
                ExtendedReply {
                    calls: calls.clone(),
                    started: started.clone(),
                    follower: follower.clone(),
                },
            )
            .observability_sink(Arc::new(FollowerAdmitted(follower)))
            .build(),
        );
        let handler = RequestHandler::new(resolver.clone());
        let (stop, wait) = oneshot::channel();
        let serve =
            handler.serve_datagrams_until(&listener, NonZeroUsize::new(2).unwrap(), async {
                wait.await.unwrap();
            });
        let requests = async {
            let leader_started = started.listen();
            let make_query = |id, size| {
                let mut input = query(id, "extended.example.");
                input.set_edns(Some(Edns::new(size)));
                input.encode().unwrap()
            };
            first.send(&make_query(21, 4096)).await.unwrap();
            leader_started.await;
            second.send(&make_query(22, 512)).await.unwrap();
            for (client, id, retains_cookie) in [(&first, 21, true), (&second, 22, false)] {
                let mut bytes = [0; 512];
                let received = client.recv(&mut bytes).await.unwrap();
                assert!(!received.truncated);
                let response = Message::decode(&bytes[..received.len]).unwrap();
                assert!(response.header.qr);
                assert_eq!(response.header.rcode, Rcode::NoError);
                assert_eq!(response.header.id, id);
                assert_eq!(response.questions, query(id, "extended.example.").questions);
                let opt = response.edns().unwrap().unwrap();
                assert_eq!(opt.extended_rcode(), 1);
                assert_eq!(opt.udp_payload_size(), 1232);
                if retains_cookie {
                    assert_eq!(
                        opt.options(),
                        &[EdnsOption::new(10, vec![0xA5; 16]).unwrap()]
                    );
                } else {
                    assert!(opt.options().is_empty());
                }
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(resolver.cache_stats().coalesced(), 1);
            assert_eq!(resolver.cache_stats().entries(), 0);
            first.send(&make_query(23, 512)).await.unwrap();
            let mut bytes = [0; 512];
            let received = first.recv(&mut bytes).await.unwrap();
            let response = Message::decode(&bytes[..received.len]).unwrap();
            assert_eq!(response.header.id, 23);
            assert_eq!(response.edns().unwrap().unwrap().extended_rcode(), 1);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert_eq!(resolver.cache_stats().entries(), 0);
            stop.send(()).unwrap();
        };
        let (result, ()) = async_lattice::join!(serve, requests);
        result.unwrap();
    });
}

struct PendingBackend {
    started: Mutex<Option<oneshot::Sender<()>>>,
    calls: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

struct DropCounter<'a>(&'a AtomicUsize);

impl Drop for DropCounter<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl UpstreamBackend for PendingBackend {
    async fn resolve(&self, _: &Message) -> Result<Message> {
        let _guard = DropCounter(&self.dropped);
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(started) = self.started.lock().unwrap().take() {
            started.send(()).unwrap();
        }
        pending().await
    }
}

impl PendingBackend {
    fn observed() -> (
        RequestHandler,
        oneshot::Receiver<()>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let (started, observed) = oneshot::channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let handler = handler(Self {
            started: Mutex::new(Some(started)),
            calls: calls.clone(),
            dropped: dropped.clone(),
        });
        (handler, observed, calls, dropped)
    }
}

#[test]
fn native_udp_capacity_pauses_reads_and_shutdown_drops_the_active_request() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    test_runtime::drive(&mut runtime, async {
        let provider = NativeProvider::new(clock.reactor().clone());
        let target = "127.0.0.1:0".parse().unwrap();
        let listener = TransportDatagramListener::bind(&provider, target)
            .await
            .unwrap();
        let client = UdpConnect::connect(&provider, target, listener.local_addr().unwrap())
            .await
            .unwrap();
        let (handler, first, calls, dropped) = PendingBackend::observed();
        let (stop, wait) = oneshot::channel();
        let serve = handler.serve_datagrams_until(&listener, NonZeroUsize::MIN, async {
            wait.await.unwrap();
        });
        let requests = async {
            client
                .send(&query(31, "first.example").encode().unwrap())
                .await
                .unwrap();
            first.await.unwrap();
            client
                .send(&query(32, "second.example").encode().unwrap())
                .await
                .unwrap();
            clock
                .sleep_until(clock.now() + Duration::from_millis(50))
                .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            stop.send(()).unwrap();
        };
        let (result, ()) = async_lattice::join!(serve, requests);
        result.unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn native_tcp_capacity_pauses_accept_and_shutdown_drops_the_active_request() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    test_runtime::drive(&mut runtime, async {
        let provider = NativeProvider::new(clock.reactor().clone());
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (handler, first, calls, dropped) = PendingBackend::observed();
        let (stop, wait) = oneshot::channel();
        let serve = handler.serve_transport_streams_until(
            &listener,
            &clock,
            NonZeroUsize::MIN,
            Duration::from_secs(3),
            async {
                wait.await.unwrap();
            },
        );
        let requests = async {
            let (_first_reader, mut first_writer) = TcpConnector::connect(&provider, address)
                .await
                .unwrap()
                .split();
            write_all(
                &mut first_writer,
                &encode_frame(&query(41, "first.example")).unwrap(),
            )
            .await
            .unwrap();
            first.await.unwrap();
            let (_second_reader, mut second_writer) = TcpConnector::connect(&provider, address)
                .await
                .unwrap()
                .split();
            write_all(
                &mut second_writer,
                &encode_frame(&query(42, "second.example")).unwrap(),
            )
            .await
            .unwrap();
            clock
                .sleep_until(clock.now() + Duration::from_millis(50))
                .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            stop.send(()).unwrap();
        };
        let (result, ()) = async_lattice::join!(serve, requests);
        result.unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    });
}

struct PendingUdpOnly {
    started: Mutex<Option<oneshot::Sender<()>>>,
    dropped: Arc<AtomicUsize>,
}

#[async_trait]
impl UpstreamBackend for PendingUdpOnly {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if query.questions[0].name == Name::from_ascii("pending.example").unwrap() {
            let _guard = DropCounter(&self.dropped);
            if let Some(started) = self.started.lock().unwrap().take() {
                started.send(()).unwrap();
            }
            return pending().await;
        }
        let mut answer = query.clone();
        answer.header.qr = true;
        Ok(answer)
    }
}

#[test]
fn shared_native_handler_keeps_tcp_alive_when_the_udp_listener_stops() {
    use crate::upstream::{
        IdCheck, PipelinedStreamBackend, PoolConfig, TcpBackendConfig, TransportTcpProvider,
        validate_response,
    };

    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    test_runtime::drive(&mut runtime, async {
        let provider = NativeProvider::new(clock.reactor().clone());
        let target = "127.0.0.1:0".parse().unwrap();
        let udp = TransportDatagramListener::bind(&provider, target)
            .await
            .unwrap();
        let tcp = TcpBind::bind(&provider, target).await.unwrap();
        let udp_client = UdpConnect::connect(&provider, target, udp.local_addr().unwrap())
            .await
            .unwrap();
        let address = tcp.local_addr().unwrap();
        let timeout = Duration::from_secs(3);
        let tcp_client = PipelinedStreamBackend::new(
            PoolConfig::new().max_connections(1),
            TransportTcpProvider::new(
                provider,
                Arc::clone(&clock),
                TcpBackendConfig {
                    server: address,
                    connect_timeout: timeout,
                    read_timeout: timeout,
                },
            ),
            timeout,
            timeout,
            "tcp",
            &address.to_string(),
            Arc::clone(&clock),
        )
        .unwrap();
        let (started, observed) = oneshot::channel();
        let dropped = Arc::new(AtomicUsize::new(0));
        let shared = handler(PendingUdpOnly {
            started: Mutex::new(Some(started)),
            dropped: Arc::clone(&dropped),
        });
        let (stop_udp, wait_udp) = oneshot::channel();
        let (stop_tcp, wait_tcp) = oneshot::channel();
        let (udp_finished, observe_udp_finished) = oneshot::channel();
        let udp_task = async {
            shared
                .serve_datagrams_until(&udp, NonZeroUsize::MIN, async {
                    wait_udp.await.unwrap();
                })
                .await
                .unwrap();
            udp_finished.send(()).unwrap();
        };
        let tcp_task = shared.serve_transport_streams_until(
            &tcp,
            clock.as_ref(),
            NonZeroUsize::MIN,
            timeout,
            async {
                wait_tcp.await.unwrap();
            },
        );
        let client = async {
            udp_client
                .send(&query(71, "pending.example").encode().unwrap())
                .await
                .unwrap();
            observed.await.unwrap();
            let first = query(72, "before.example");
            validate_response(
                &first,
                &tcp_client.resolve(&first).await.unwrap(),
                IdCheck::Match,
            )
            .unwrap();
            assert_eq!(dropped.load(Ordering::SeqCst), 0);
            stop_udp.send(()).unwrap();
            observe_udp_finished.await.unwrap();
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
            let second = query(73, "after.example");
            validate_response(
                &second,
                &tcp_client.resolve(&second).await.unwrap(),
                IdCheck::Match,
            )
            .unwrap();
            assert_eq!(tcp_client.stats().connections_opened(), 1);
            stop_tcp.send(()).unwrap();
        };
        let (((), tcp_result), ()) =
            async_lattice::join!(async { async_lattice::join!(udp_task, tcp_task) }, client);
        tcp_result.unwrap();
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
