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
    Class, Header, Message, Name, Opcode, Question, Rcode, RecordType, SplitDnsPolicy,
    UpstreamGroupId,
};
use event_listener::Event;
use transport_lattice::{
    NativeProvider,
    platform::{ConnectedUdpSocket, TcpBind, TcpConnection, TcpConnector, TcpListener, UdpConnect},
};

use super::{RequestHandler, TransportDatagramListener};
use crate::{
    engine::Resolver,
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
fn native_udp_listener_processes_two_requests_concurrently() {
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
                client
                    .send(&query(id, name).encode().unwrap())
                    .await
                    .unwrap();
            }
            let mut ids = Vec::new();
            for _ in 0..2 {
                let mut bytes = [0; 512];
                let received = client.recv(&mut bytes).await.unwrap();
                assert!(!received.truncated);
                ids.push(Message::decode(&bytes[..received.len]).unwrap().header.id);
            }
            ids.sort_unstable();
            assert_eq!(ids, [21, 22]);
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
