use super::*;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Default)]
struct MockSocket {
    received: Mutex<VecDeque<Vec<u8>>>,
    sent: Mutex<Vec<Message>>,
    receive_buffers: Mutex<Vec<usize>>,
    send_buffers: Mutex<Vec<usize>>,
    connects: AtomicUsize,
}
#[async_trait]
impl DatagramSocket for Arc<MockSocket> {
    async fn send(&self, bytes: &[u8], _: Duration) -> Result<()> {
        self.send_buffers
            .lock()
            .unwrap()
            .push(bytes.as_ptr() as usize);
        self.sent.lock().unwrap().push(Message::decode(bytes)?);
        Ok(())
    }
    async fn recv(&self, buffer: &mut [u8], _: Instant) -> Result<usize> {
        self.receive_buffers
            .lock()
            .unwrap()
            .push(buffer.as_ptr() as usize);
        let bytes = self
            .received
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(Error::Timeout)?;
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}
struct Provider(Arc<MockSocket>);
#[async_trait]
impl DatagramProvider for Provider {
    fn sleep(&self, _: Duration) -> crate::executor::BoxTask {
        Box::pin(std::future::pending())
    }

    async fn connect(
        &self,
        _: SocketAddr,
        _: SocketAddr,
        _: Duration,
    ) -> Result<Box<dyn DatagramSocket>> {
        self.0.connects.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(self.0.clone()))
    }
}
struct Fallback(AtomicUsize);
#[async_trait]
impl UpstreamBackend for Fallback {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut response = query.clone();
        response.header.qr = true;
        Ok(response)
    }
}
fn query() -> Message {
    Message {
        header: Header {
            id: 7,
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
fn backend(socket: Arc<MockSocket>, fallback: Arc<Fallback>) -> DatagramBackend {
    DatagramBackend::new(
        UdpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            timeout: Duration::from_secs(1),
            bind_addr: None,
        },
        Arc::new(Provider(socket)),
        fallback,
    )
}

#[test]
fn ignores_wrong_responses_and_falls_back_on_truncation_without_tokio() {
    let query = query();
    let mut wrong = query.clone();
    wrong.header.qr = true;
    wrong.header.id += 1;
    let mut truncated = query.clone();
    truncated.header.qr = true;
    truncated.header.truncated = true;
    let socket = Arc::new(MockSocket::default());
    socket.received.lock().unwrap().extend([
        vec![1],
        wrong.encode().unwrap(),
        truncated.encode().unwrap(),
    ]);
    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let response =
        crate::test_runtime::run(backend(socket.clone(), fallback.clone()).resolve(&query))
            .unwrap();
    assert!(response.header.qr);
    assert!(!response.header.truncated);
    assert_eq!(fallback.0.load(Ordering::SeqCst), 1);
    assert_eq!(socket.sent.lock().unwrap().len(), 1);
}

#[test]
fn immediately_ready_invalid_datagrams_yield_between_receives() {
    use std::{
        future::Future,
        task::{Context, Poll, Wake, Waker},
    };

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);
    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let query = query();
    let mut answer = query.clone();
    answer.header.qr = true;
    let mut wrong = answer.clone();
    wrong.header.id += 1;
    let socket = Arc::new(MockSocket::default());
    socket.received.lock().unwrap().extend([
        vec![1],
        wrong.encode().unwrap(),
        answer.encode().unwrap(),
    ]);
    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let backend = backend(Arc::clone(&socket), Arc::clone(&fallback));
    let mut exchange = std::pin::pin!(backend.resolve(&query));
    let wakes = Arc::new(WakeCounter::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);

    assert!(exchange.as_mut().poll(&mut cx).is_pending());
    assert_eq!(socket.received.lock().unwrap().len(), 2);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(exchange.as_mut().poll(&mut cx).is_pending());
    assert_eq!(socket.received.lock().unwrap().len(), 1);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
    assert_eq!(exchange.as_mut().poll(&mut cx), Poll::Ready(Ok(answer)));
    assert_eq!(socket.sent.lock().unwrap().len(), 1);
    assert_eq!(fallback.0.load(Ordering::SeqCst), 0);
    let buffers = socket.receive_buffers.lock().unwrap();
    assert_eq!(buffers.len(), 3);
    assert!(buffers.iter().all(|&address| address == buffers[0]));
    assert_eq!(*socket.send_buffers.lock().unwrap(), [buffers[0]]);
}

#[test]
fn retries_without_added_edns_on_formerr() {
    let query = query();
    let mut rejected = query.clone();
    rejected.header.qr = true;
    rejected.header.rcode = Rcode::FormErr;
    let mut answer = query.clone();
    answer.header.qr = true;
    let socket = Arc::new(MockSocket::default());
    socket
        .received
        .lock()
        .unwrap()
        .extend([rejected.encode().unwrap(), answer.encode().unwrap()]);
    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let response = crate::test_runtime::run(
        backend(socket.clone(), fallback)
            .with_edns_udp_payload_size(1232)
            .resolve(&query),
    )
    .unwrap();
    assert_eq!(response.header.rcode, Rcode::NoError);
    let sent = socket.sent.lock().unwrap();
    assert!(sent[0].edns().unwrap().is_some());
    assert!(sent[1].edns().unwrap().is_none());
    let buffers = socket.receive_buffers.lock().unwrap();
    assert_eq!(buffers.len(), 2);
    assert_eq!(buffers[0], buffers[1]);
    assert_eq!(*socket.send_buffers.lock().unwrap(), [buffers[0]; 2]);
    assert_eq!(sent[1], query);
    assert_eq!(sent[0].edns().unwrap().unwrap().udp_payload_size(), 1232);
    assert_eq!(query.edns().unwrap(), None);
}

#[test]
fn deadline_cancels_pending_stream_fallback_without_tokio() {
    struct ExpiredTimerProvider(Arc<MockSocket>);
    #[async_trait]
    impl DatagramProvider for ExpiredTimerProvider {
        fn sleep(&self, _: Duration) -> crate::executor::BoxTask {
            Box::pin(std::future::ready(()))
        }
        async fn connect(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: Duration,
        ) -> Result<Box<dyn DatagramSocket>> {
            Ok(Box::new(self.0.clone()))
        }
    }

    struct PendingFallback {
        started: AtomicUsize,
        dropped: AtomicUsize,
    }

    struct DropGuard<'a>(&'a AtomicUsize);
    impl Drop for DropGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl UpstreamBackend for PendingFallback {
        async fn resolve(&self, _: &Message) -> Result<Message> {
            self.started.fetch_add(1, Ordering::SeqCst);
            let _guard = DropGuard(&self.dropped);
            std::future::pending().await
        }
    }

    let query = query();
    let mut truncated = query.clone();
    truncated.header.qr = true;
    truncated.header.truncated = true;
    let socket = Arc::new(MockSocket::default());
    socket
        .received
        .lock()
        .unwrap()
        .push_back(truncated.encode().unwrap());
    let fallback = Arc::new(PendingFallback {
        started: AtomicUsize::new(0),
        dropped: AtomicUsize::new(0),
    });
    let backend = DatagramBackend::new(
        UdpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            timeout: Duration::from_secs(60),
            bind_addr: None,
        },
        Arc::new(ExpiredTimerProvider(socket)),
        fallback.clone(),
    );
    // The test timer models the deadline firing while the fallback is pending.
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query)),
        Err(Error::Timeout)
    ));
    assert_eq!(fallback.started.load(Ordering::SeqCst), 1);
    assert_eq!(fallback.dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn zero_udp_budget_does_not_open_socket_or_call_fallback() {
    struct NoIo;
    #[async_trait]
    impl DatagramProvider for NoIo {
        fn sleep(&self, _: Duration) -> crate::executor::BoxTask {
            panic!("zero budget must not create a timer")
        }
        async fn connect(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: Duration,
        ) -> Result<Box<dyn DatagramSocket>> {
            panic!("zero budget must not open a socket")
        }
    }

    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let backend = DatagramBackend::new(
        UdpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            timeout: Duration::ZERO,
            bind_addr: None,
        },
        Arc::new(NoIo),
        fallback.clone(),
    );
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query())),
        Err(Error::Timeout)
    ));
    assert_eq!(fallback.0.load(Ordering::SeqCst), 0);
}

#[test]
fn truncated_reply_releases_connected_udp_handle_before_fallback() {
    struct InspectFallback(Arc<MockSocket>);

    #[async_trait]
    impl UpstreamBackend for InspectFallback {
        async fn resolve(&self, query: &Message) -> Result<Message> {
            // The test, provider and fallback own one reference each.
            // The connected handle must already have been dropped.
            assert_eq!(Arc::strong_count(&self.0), 3);
            let mut answer = query.clone();
            answer.header.qr = true;
            Ok(answer)
        }
    }

    let query = query();
    let mut truncated = query.clone();
    truncated.header.qr = true;
    truncated.header.truncated = true;
    let socket = Arc::new(MockSocket::default());
    socket
        .received
        .lock()
        .unwrap()
        .push_back(truncated.encode().unwrap());
    let backend = DatagramBackend::new(
        UdpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            timeout: Duration::from_secs(2),
            bind_addr: None,
        },
        Arc::new(Provider(socket.clone())),
        Arc::new(InspectFallback(socket.clone())),
    );
    let answer = crate::test_runtime::run(backend.resolve(&query)).unwrap();
    assert!(answer.header.qr);
    assert!(!answer.header.truncated);
}

#[test]
fn injected_clock_bounds_socket_setup_edns_retry_and_tcp_fallback() {
    struct Driver {
        start: Instant,
        elapsed: Mutex<Duration>,
        sends: AtomicUsize,
        expire: bool,
    }

    #[async_trait]
    impl DatagramProvider for Arc<Driver> {
        fn now(&self) -> Instant {
            self.start + *self.elapsed.lock().unwrap()
        }

        fn sleep(&self, _: Duration) -> BoxTask {
            panic!("the exchange should arm the exact absolute deadline")
        }

        fn sleep_until(&self, deadline: Instant) -> BoxTask {
            assert_eq!(deadline, self.start + Duration::from_secs(1));
            Box::pin(std::future::pending())
        }

        async fn connect(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            remaining: Duration,
        ) -> Result<Box<dyn DatagramSocket>> {
            assert_eq!(remaining, Duration::from_secs(1));
            *self.elapsed.lock().unwrap() = Duration::from_millis(250);
            Ok(Box::new(Arc::clone(self)))
        }
    }

    #[async_trait]
    impl DatagramSocket for Arc<Driver> {
        async fn send(&self, packet: &[u8], remaining: Duration) -> Result<()> {
            let first = self.sends.fetch_add(1, Ordering::SeqCst) == 0;
            assert_eq!(Message::decode(packet)?.edns()?.is_some(), first);
            assert_eq!(
                remaining,
                Duration::from_millis(if first { 750 } else { 500 })
            );
            Ok(())
        }

        async fn recv(&self, buffer: &mut [u8], deadline: Instant) -> Result<usize> {
            assert_eq!(deadline, self.start + Duration::from_secs(1));
            let first = self.sends.load(Ordering::SeqCst) == 1;
            let mut answer = query();
            answer.header.qr = true;
            if first {
                answer.header.rcode = Rcode::FormErr;
                *self.elapsed.lock().unwrap() = Duration::from_millis(500);
            } else {
                answer.header.truncated = true;
                *self.elapsed.lock().unwrap() =
                    Duration::from_millis(if self.expire { 1_000 } else { 750 });
            }
            let wire = answer.encode()?;
            buffer[..wire.len()].copy_from_slice(&wire);
            Ok(wire.len())
        }
    }

    for expire in [false, true] {
        let driver = Arc::new(Driver {
            start: Instant::now() + Duration::from_secs(600),
            elapsed: Mutex::new(Duration::ZERO),
            sends: AtomicUsize::new(0),
            expire,
        });
        let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
        let backend = DatagramBackend::new(
            UdpBackendConfig {
                server: "127.0.0.1:53".parse().unwrap(),
                timeout: Duration::from_secs(1),
                bind_addr: None,
            },
            Arc::new(Arc::clone(&driver)),
            fallback.clone(),
        )
        .with_edns_udp_payload_size(1232);
        let result = crate::test_runtime::run(backend.resolve(&query()));
        assert_eq!(driver.sends.load(Ordering::SeqCst), 2);
        if expire {
            assert!(matches!(result, Err(Error::Timeout)));
            assert_eq!(fallback.0.load(Ordering::SeqCst), 0);
        } else {
            assert!(!result.unwrap().header.truncated);
            assert_eq!(fallback.0.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn truncated_tcp_fallback_is_not_reported_as_a_success_or_retried() {
    struct StillTruncated(AtomicUsize);

    #[async_trait]
    impl UpstreamBackend for StillTruncated {
        async fn resolve(&self, query: &Message) -> Result<Message> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut answer = query.clone();
            answer.header.qr = true;
            answer.header.truncated = true;
            Ok(answer)
        }
    }

    let query = query();
    let mut truncated = query.clone();
    truncated.header.qr = true;
    truncated.header.truncated = true;
    let socket = Arc::new(MockSocket::default());
    socket
        .received
        .lock()
        .unwrap()
        .push_back(truncated.encode().unwrap());
    let fallback = Arc::new(StillTruncated(AtomicUsize::new(0)));
    let backend = DatagramBackend::new(
        UdpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            timeout: Duration::from_secs(1),
            bind_addr: None,
        },
        Arc::new(Provider(socket.clone())),
        fallback.clone(),
    );
    let outcome = crate::test_runtime::run(backend.resolve(&query));
    assert!(matches!(outcome, Err(Error::Transport(_))), "{outcome:?}");
    assert_eq!(socket.sent.lock().unwrap().len(), 1);
    assert_eq!(fallback.0.load(Ordering::SeqCst), 1);
}

#[test]
fn rejects_impossible_udp_candidates_without_calling_the_dns_decoder() {
    let sent = query();
    let mut reply = sent.clone();
    reply.header.qr = true;

    let good = reply.encode().unwrap();
    let mut wrong_id = reply.clone();
    wrong_id.header.id ^= 1;
    let mut wrong_count = reply.clone();
    wrong_count.questions.clear();

    for bytes in [
        good[..11].to_vec(),
        wrong_id.encode().unwrap(),
        sent.encode().unwrap(),
        wrong_count.encode().unwrap(),
    ] {
        assert!(decode_candidate(&sent, &bytes, |_| panic!("called full DNS decoder")).is_none());
    }

    let mut wrong_question = reply;
    wrong_question.questions[0].name = Name::from_ascii("example.org").unwrap();
    let calls = std::cell::Cell::new(0);
    for (wire, accepted) in [(wrong_question.encode().unwrap(), false), (good, true)] {
        let got = decode_candidate(&sent, &wire, |data| {
            calls.set(calls.get() + 1);
            Message::decode(data)
        });
        assert_eq!(got.is_some(), accepted);
    }
    assert_eq!(calls.get(), 1);
}

#[test]
fn empty_edns_advertisement_matches_wire_model_without_reallocating() {
    let request = query();
    let mut buffer = vec![0xa5; UDP_RECV_BUFFER_LEN];
    let address = buffer.as_ptr();
    let len = encode_query(&request, Some(1232), &mut buffer).unwrap();
    let mut expected = query();
    expected.set_edns(Some(dns_lattice_model::Edns::new(1232)));
    assert_eq!(&buffer[..len], expected.encode().unwrap());
    assert_eq!(buffer[len], 0xa5);
    assert_eq!(buffer.as_ptr(), address);
    let retry_len = encode_query(&request, None, &mut buffer).unwrap();
    assert_eq!(&buffer[..retry_len], request.encode().unwrap());
    assert_eq!(len - retry_len, 11);
    assert_eq!(buffer.as_ptr(), address);
    assert_eq!(
        encode_query(&request, Some(1232), &mut buffer[..len - 1]),
        Err(Error::MessageTooLong)
    );
}

#[test]
fn borrowed_question_filter_accepts_compression_and_case_without_materializing_names() {
    let mut sent = query();
    sent.questions.push(Question {
        name: Name::from_ascii("EXAMPLE.COM").unwrap(),
        qtype: RecordType::A,
        qclass: Class::In,
    });
    let wire = sent.encode().unwrap();
    // Second name starts immediately after the first question.
    let second = 12 + sent.questions[0].name.wire_len() + 4;
    let mut compressed = wire[..second].to_vec();
    compressed[2] |= 0x80;
    compressed.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert!(sent.matches_wire_questions(&compressed));
    assert!(decode_candidate(&sent, &compressed, Message::decode).is_some());

    for bad in [
        [0xc0, second as u8, 0, 1, 0, 1], // self pointer
        [0xc0, 0xff, 0, 1, 0, 1],         // forward pointer
        [0x40, 0, 0, 1, 0, 1],            // reserved label type
        [0xc0, 12, 0, 28, 0, 1],          // wrong record type
        [0xc0, 12, 0, 1, 0, 3],           // wrong class
    ] {
        compressed[second..].copy_from_slice(&bad);
        assert!(
            decode_candidate(&sent, &compressed, |_| {
                panic!("invalid question must not reach owned decoder")
            })
            .is_none()
        );
    }
    compressed.truncate(second + 1);
    assert!(!sent.matches_wire_questions(&compressed));
}

#[test]
fn borrowed_name_filter_terminates_label_pointer_cycles() {
    let mut sent = query();
    sent.questions[0].name = Name::from_ascii("a.a.a.a").unwrap();
    let mut data = sent.encode().unwrap();
    data.truncate(12);
    data.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);
    assert!(!sent.matches_wire_questions(&data));
}

#[test]
fn caller_owned_edns_is_forwarded_without_replacement() {
    let mut sent = query();
    let mut edns = dns_lattice_model::Edns::new(4096);
    edns.push_option(dns_lattice_model::EdnsOption::new(12, vec![0; 8]).unwrap());
    sent.set_edns(Some(edns));
    let mut reply = sent.clone();
    reply.header.qr = true;
    let socket = Arc::new(MockSocket::default());
    socket
        .received
        .lock()
        .unwrap()
        .push_back(reply.encode().unwrap());
    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let answer = crate::test_runtime::run(
        backend(Arc::clone(&socket), fallback)
            .with_edns_udp_payload_size(1232)
            .resolve(&sent),
    )
    .unwrap();
    assert_eq!(answer, reply);
    assert_eq!(*socket.sent.lock().unwrap(), [sent]);
}

mod materia_pool;
