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
}
#[async_trait]
impl DatagramSocket for Arc<MockSocket> {
    async fn send(&self, bytes: &[u8], _: Duration) -> Result<()> {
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
    assert!(tokio::runtime::Handle::try_current().is_err());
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
}

#[cfg(feature = "async-io")]
mod compatibility_loopback {
    use super::*;

    struct AsyncIoSocket(async_io::Async<std::net::UdpSocket>);

    async fn bounded<T>(
        duration: Duration,
        operation: impl std::future::Future<Output = std::io::Result<T>>,
    ) -> Result<T> {
        let mut operation = std::pin::pin!(operation);
        let mut timer = std::pin::pin!(async_io::Timer::after(duration));
        std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(value) = operation.as_mut().poll(cx) {
                return std::task::Poll::Ready(
                    value.map_err(|err| Error::Transport(err.to_string())),
                );
            }
            if timer.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(Err(Error::Timeout));
            }
            std::task::Poll::Pending
        })
        .await
    }

    #[async_trait]
    impl DatagramSocket for AsyncIoSocket {
        async fn send(&self, data: &[u8], timeout: Duration) -> Result<()> {
            let len = bounded(timeout, self.0.write_with(|socket| socket.send(data))).await?;
            if len != data.len() {
                return Err(Error::Transport("short UDP write".into()));
            }
            Ok(())
        }
        async fn recv(&self, buffer: &mut [u8], deadline: Instant) -> Result<usize> {
            bounded(
                deadline.saturating_duration_since(Instant::now()),
                self.0.read_with(|socket| socket.recv(buffer)),
            )
            .await
        }
    }
    struct AsyncIoProvider;
    #[async_trait]
    impl DatagramProvider for AsyncIoProvider {
        fn sleep(&self, duration: Duration) -> crate::executor::BoxTask {
            let timer = async_io::Timer::after(duration);
            Box::pin(async move {
                timer.await;
            })
        }

        async fn connect(
            &self,
            local: SocketAddr,
            server: SocketAddr,
            _: Duration,
        ) -> Result<Box<dyn DatagramSocket>> {
            let socket = std::net::UdpSocket::bind(local)
                .map_err(|err| Error::Transport(err.to_string()))?;
            socket
                .connect(server)
                .map_err(|err| Error::Transport(err.to_string()))?;
            Ok(Box::new(AsyncIoSocket(
                async_io::Async::new(socket).map_err(|err| Error::Transport(err.to_string()))?,
            )))
        }
    }

    #[test]
    fn exchanges_real_udp_with_async_io_without_tokio() {
        assert!(tokio::runtime::Handle::try_current().is_err());
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = server.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut data = [0; 4096];
            let (length, peer) = server.recv_from(&mut data).unwrap();
            let mut response = Message::decode(&data[..length]).unwrap();
            response.header.qr = true;
            server.send_to(&response.encode().unwrap(), peer).unwrap();
        });
        let backend = DatagramBackend::new(
            UdpBackendConfig {
                server: address,
                timeout: Duration::from_secs(1),
                bind_addr: None,
            },
            Arc::new(AsyncIoProvider),
            Arc::new(Fallback(AtomicUsize::new(0))),
        );
        let answer = async_io::block_on(backend.resolve(&query())).unwrap();
        assert!(answer.header.qr);
        worker.join().unwrap();
    }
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
