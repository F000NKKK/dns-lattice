use super::*;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};
use std::sync::Mutex;

struct MockProvider {
    response: Vec<u8>,
    written: Arc<Mutex<Vec<u8>>>,
}
struct MockStream {
    response: Vec<u8>,
    offset: usize,
    written: Arc<Mutex<Vec<u8>>>,
}
#[async_trait]
impl StreamProvider for MockProvider {
    fn sleep(&self, _: Duration) -> BoxTask {
        Box::pin(std::future::pending())
    }

    async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
        Ok(Box::new(MockStream {
            response: self.response.clone(),
            offset: 0,
            written: self.written.clone(),
        }))
    }
}
#[async_trait]
impl ByteStream for MockStream {
    async fn write_all(&mut self, data: &[u8], _: Duration) -> Result<()> {
        self.written.lock().unwrap().extend_from_slice(data);
        self.offset = 0;
        Ok(())
    }
    async fn read_exact(&mut self, buffer: &mut [u8], _: Duration) -> Result<()> {
        let end = self.offset + buffer.len();
        let bytes = self
            .response
            .get(self.offset..end)
            .ok_or_else(|| Error::Transport("unexpected EOF".into()))?;
        buffer.copy_from_slice(bytes);
        self.offset = end;
        Ok(())
    }
}
fn query() -> Message {
    Message {
        header: Header {
            id: 19,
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
fn frame(message: &Message) -> Vec<u8> {
    let payload = message.encode().unwrap();
    let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    frame
}

#[test]
fn exchanges_framed_dns_and_rejects_mismatches_without_tokio() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let query = query();
    let mut response = query.clone();
    response.header.qr = true;
    let written = Arc::new(Mutex::new(Vec::new()));
    let config = TcpBackendConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
    };
    let backend = StreamBackend::new(
        config.clone(),
        Arc::new(MockProvider {
            response: frame(&response),
            written: written.clone(),
        }),
    );
    assert_eq!(
        crate::test_runtime::run(backend.resolve(&query)).unwrap(),
        response
    );
    assert_eq!(*written.lock().unwrap(), frame(&query));
    response.header.id += 1;
    let backend = StreamBackend::new(
        config,
        Arc::new(MockProvider {
            response: frame(&response),
            written,
        }),
    );
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query)),
        Err(Error::Transport(_))
    ));
}

#[test]
fn idle_pool_reuses_only_successful_connections() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CountingProvider {
        response: Vec<u8>,
        count: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl StreamProvider for CountingProvider {
        fn sleep(&self, _: Duration) -> BoxTask {
            Box::pin(std::future::pending())
        }

        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MockStream {
                response: self.response.clone(),
                offset: 0,
                written: Arc::new(Mutex::new(Vec::new())),
            }))
        }
    }
    let query = query();
    let mut answer = query.clone();
    answer.header.qr = true;
    let count = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingProvider {
        response: frame(&answer),
        count: count.clone(),
    });
    let config = TcpBackendConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
    };
    let backend =
        StreamBackend::new(config.clone(), provider).with_idle_pool(1, Duration::from_secs(30));
    crate::test_runtime::run(backend.resolve(&query)).unwrap();
    crate::test_runtime::run(backend.resolve(&query)).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
    answer.header.id += 1;
    let invalid_count = Arc::new(AtomicUsize::new(0));
    let invalid = StreamBackend::new(
        config,
        Arc::new(CountingProvider {
            response: frame(&answer),
            count: invalid_count.clone(),
        }),
    )
    .with_idle_pool(1, Duration::from_secs(30));
    assert!(crate::test_runtime::run(invalid.resolve(&query)).is_err());
    assert!(crate::test_runtime::run(invalid.resolve(&query)).is_err());
    assert_eq!(invalid_count.load(Ordering::SeqCst), 2);
}

#[test]
fn cancelled_exchange_drops_connection_instead_of_pooling_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct PendingProvider(Arc<AtomicUsize>);
    struct PendingStream(Arc<AtomicUsize>);
    impl Drop for PendingStream {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl StreamProvider for PendingProvider {
        fn sleep(&self, _: Duration) -> BoxTask {
            Box::pin(std::future::pending())
        }

        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            Ok(Box::new(PendingStream(self.0.clone())))
        }
    }
    #[async_trait]
    impl ByteStream for PendingStream {
        async fn write_all(&mut self, _: &[u8], _: Duration) -> Result<()> {
            std::future::pending().await
        }
        async fn read_exact(&mut self, _: &mut [u8], _: Duration) -> Result<()> {
            unreachable!()
        }
    }
    let drops = Arc::new(AtomicUsize::new(0));
    let config = TcpBackendConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
    };
    let backend = StreamBackend::new(config, Arc::new(PendingProvider(drops.clone())))
        .with_idle_pool(1, Duration::from_secs(30));
    let query = query();
    let mut future = Box::pin(backend.resolve(&query));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(future.as_mut().poll(&mut cx).is_pending());
    drop(future);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn closed_idle_stream_is_reconnected_once_for_a_query() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct ClosingProvider {
        response: Vec<u8>,
        connects: Arc<AtomicUsize>,
    }
    struct ClosingStream {
        inner: MockStream,
        writes: usize,
    }
    #[async_trait]
    impl StreamProvider for ClosingProvider {
        fn sleep(&self, _: Duration) -> BoxTask {
            Box::pin(std::future::pending())
        }

        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(ClosingStream {
                inner: MockStream {
                    response: self.response.clone(),
                    offset: 0,
                    written: Arc::new(Mutex::new(Vec::new())),
                },
                writes: 0,
            }))
        }
    }
    #[async_trait]
    impl ByteStream for ClosingStream {
        async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
            self.writes += 1;
            if self.writes > 1 {
                return Err(Error::Transport("closed".into()));
            }
            self.inner.write_all(data, timeout).await
        }
        async fn read_exact(&mut self, data: &mut [u8], timeout: Duration) -> Result<()> {
            self.inner.read_exact(data, timeout).await
        }
    }
    let query = query();
    let mut answer = query.clone();
    answer.header.qr = true;
    let connects = Arc::new(AtomicUsize::new(0));
    let config = TcpBackendConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
    };
    let backend = StreamBackend::new(
        config,
        Arc::new(ClosingProvider {
            response: frame(&answer),
            connects: connects.clone(),
        }),
    )
    .with_idle_pool(1, Duration::from_secs(30));
    crate::test_runtime::run(backend.resolve(&query)).unwrap();
    crate::test_runtime::run(backend.resolve(&query)).unwrap();
    assert_eq!(connects.load(Ordering::SeqCst), 2);
    let mut update = query.clone();
    update.header.opcode = Opcode::Update;
    let mut update_answer = update.clone();
    update_answer.header.qr = true;
    let update_connects = Arc::new(AtomicUsize::new(0));
    let update_config = TcpBackendConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
    };
    let update_backend = StreamBackend::new(
        update_config,
        Arc::new(ClosingProvider {
            response: frame(&update_answer),
            connects: update_connects.clone(),
        }),
    )
    .with_idle_pool(1, Duration::from_secs(30));
    crate::test_runtime::run(update_backend.resolve(&update)).unwrap();
    assert!(matches!(
        crate::test_runtime::run(update_backend.resolve(&update)),
        Err(Error::Transport(_))
    ));
    assert_eq!(update_connects.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "async-io")]
mod compatibility_loopback {
    use super::*;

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
    struct AsyncIoStream(async_io::Async<std::net::TcpStream>);
    #[async_trait]
    impl ByteStream for AsyncIoStream {
        async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
            use std::io::Write;
            bounded(timeout, async {
                let mut remaining = data;
                while !remaining.is_empty() {
                    let written = self
                        .0
                        .write_with(|mut socket| socket.write(remaining))
                        .await?;
                    if written == 0 {
                        return Err(std::io::ErrorKind::WriteZero.into());
                    }
                    remaining = &remaining[written..];
                }
                Ok(())
            })
            .await
        }
        async fn read_exact(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<()> {
            use std::io::Read;
            bounded(timeout, async {
                let mut remaining = buffer;
                while !remaining.is_empty() {
                    let count = self
                        .0
                        .read_with(|mut socket| socket.read(remaining))
                        .await?;
                    if count == 0 {
                        return Err(std::io::ErrorKind::UnexpectedEof.into());
                    }
                    remaining = &mut remaining[count..];
                }
                Ok(())
            })
            .await
        }
    }
    struct AsyncIoProvider;
    #[async_trait]
    impl StreamProvider for AsyncIoProvider {
        fn sleep(&self, duration: Duration) -> BoxTask {
            let timer = async_io::Timer::after(duration);
            Box::pin(async move {
                timer.await;
            })
        }

        async fn connect(
            &self,
            server: SocketAddr,
            timeout: Duration,
        ) -> Result<Box<dyn ByteStream>> {
            Ok(Box::new(AsyncIoStream(
                bounded(
                    timeout,
                    async_io::Async::<std::net::TcpStream>::connect(server),
                )
                .await?,
            )))
        }
    }

    #[test]
    fn exchanges_real_tcp_via_async_io_without_tokio() {
        use std::io::{Read, Write};
        assert!(tokio::runtime::Handle::try_current().is_err());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let mut payload = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut payload).unwrap();
            let mut response = Message::decode(&payload).unwrap();
            response.header.qr = true;
            stream.write_all(&frame(&response)).unwrap();
        });
        let backend = StreamBackend::new(
            TcpBackendConfig {
                server: address,
                connect_timeout: Duration::from_secs(1),
                read_timeout: Duration::from_secs(1),
            },
            Arc::new(AsyncIoProvider),
        );
        let result = async_io::block_on(backend.resolve(&query())).unwrap();
        assert!(result.header.qr);
        worker.join().unwrap();
    }
}

#[test]
fn stream_exchange_passes_decreasing_operation_budgets() {
    struct BudgetStream {
        inner: MockStream,
        budgets: Vec<Duration>,
    }
    #[async_trait]
    impl ByteStream for BudgetStream {
        async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
            self.budgets.push(timeout);
            self.inner.write_all(data, timeout).await
        }
        async fn read_exact(&mut self, data: &mut [u8], timeout: Duration) -> Result<()> {
            self.budgets.push(timeout);
            self.inner.read_exact(data, timeout).await
        }
    }
    let request = query();
    let mut answer = request.clone();
    answer.header.qr = true;
    let mut stream = BudgetStream {
        inner: MockStream {
            response: frame(&answer),
            offset: 0,
            written: Arc::new(Mutex::new(Vec::new())),
        },
        budgets: Vec::new(),
    };
    let limit = Duration::from_secs(1);
    let mut buffer = Vec::new();
    let result = crate::test_runtime::run(exchange(
        &mut stream,
        &frame(&request),
        &request,
        limit,
        &mut buffer,
    ));
    assert!(result.is_ok());
    assert_eq!(stream.budgets.len(), 3);
    assert!(stream.budgets.iter().all(|budget| *budget <= limit));
    assert!(stream.budgets.windows(2).all(|pair| pair[0] >= pair[1]));
    let result = crate::test_runtime::run(exchange(
        &mut stream,
        &frame(&request),
        &request,
        Duration::ZERO,
        &mut buffer,
    ));
    assert!(matches!(result, Err(ExchangeError::Io(Error::Timeout))));
    assert_eq!(stream.budgets.len(), 3);
}

#[test]
fn connect_deadline_drops_pending_connection_attempt() {
    struct PendingConnect {
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }
    struct Guard(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl StreamProvider for PendingConnect {
        fn sleep(&self, _: Duration) -> BoxTask {
            Box::pin(std::future::ready(()))
        }
        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            let _guard = Guard(self.dropped.clone());
            std::future::pending().await
        }
    }
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
        },
        Arc::new(PendingConnect {
            dropped: dropped.clone(),
        }),
    );
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query())),
        Err(Error::Timeout)
    ));
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn expired_reused_stream_is_dropped_without_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Provider {
        connects: AtomicUsize,
        timers: AtomicUsize,
        drops: Arc<AtomicUsize>,
        response: Vec<u8>,
    }
    struct Stream {
        inner: MockStream,
        writes: usize,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for Stream {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl StreamProvider for Provider {
        fn sleep(&self, _: Duration) -> BoxTask {
            // First connect and exchange succeed. The next exchange expires.
            if self.timers.fetch_add(1, Ordering::SeqCst) == 2 {
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        }
        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Stream {
                inner: MockStream {
                    response: self.response.clone(),
                    offset: 0,
                    written: Arc::new(Mutex::new(Vec::new())),
                },
                writes: 0,
                drops: self.drops.clone(),
            }))
        }
    }
    #[async_trait]
    impl ByteStream for Stream {
        async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
            self.writes += 1;
            if self.writes > 1 {
                return std::future::pending().await;
            }
            self.inner.write_all(data, timeout).await
        }
        async fn read_exact(&mut self, data: &mut [u8], timeout: Duration) -> Result<()> {
            self.inner.read_exact(data, timeout).await
        }
    }
    let query = query();
    let mut answer = query.clone();
    answer.header.qr = true;
    let drops = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(Provider {
        connects: AtomicUsize::new(0),
        timers: AtomicUsize::new(0),
        drops: drops.clone(),
        response: frame(&answer),
    });
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
        },
        provider.clone(),
    )
    .with_idle_pool(1, Duration::from_secs(60));
    assert!(crate::test_runtime::run(backend.resolve(&query)).is_ok());
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query)),
        Err(Error::Timeout)
    ));
    assert_eq!(provider.connects.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(crate::test_runtime::run(backend.resolve(&query)).is_ok());
    assert_eq!(provider.connects.load(Ordering::SeqCst), 2);
}

#[test]
fn stream_admission_bounds_connects_and_recovers_after_cancellation() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    struct PendingProvider(AtomicUsize);

    #[async_trait]
    impl StreamProvider for PendingProvider {
        fn sleep(&self, _: Duration) -> BoxTask {
            Box::pin(std::future::pending())
        }

        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }
    }

    let provider = Arc::new(PendingProvider(AtomicUsize::new(0)));
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
        },
        provider.clone(),
    )
    .with_max_in_flight(NonZeroUsize::new(1).unwrap());
    let request = query();
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = Box::pin(backend.resolve(&request));
    let mut second = Box::pin(backend.resolve(&request));
    let mut third = Box::pin(backend.resolve(&request));

    assert!(matches!(first.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(third.as_mut().poll(&mut cx), Poll::Pending));
    assert_eq!(provider.0.load(Ordering::SeqCst), 1);
    let admission = backend.admission.as_ref().unwrap();
    assert_eq!(admission.waiting(), 2);

    drop(second);
    assert_eq!(admission.waiting(), 1);
    drop(first);
    assert!(third.as_mut().poll(&mut cx).is_pending());
    assert_eq!(provider.0.load(Ordering::SeqCst), 2);
    drop(third);
    assert_eq!(admission.available_permits(), 1);
    assert_eq!(admission.waiting(), 0);
}

#[test]
fn admission_timeout_removes_waiter_without_connecting() {
    struct ExpiredTimerProvider;

    #[async_trait]
    impl StreamProvider for ExpiredTimerProvider {
        fn sleep(&self, _: Duration) -> BoxTask {
            Box::pin(std::future::ready(()))
        }

        async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
            panic!("queued request must not connect")
        }
    }

    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
        },
        Arc::new(ExpiredTimerProvider),
    )
    .with_max_in_flight(NonZeroUsize::new(1).unwrap());
    let admission = backend.admission.as_ref().unwrap();
    let held = admission.try_acquire().unwrap();
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query())),
        Err(Error::Timeout)
    ));
    assert_eq!(admission.waiting(), 0);
    assert_eq!(admission.available_permits(), 0);
    drop(held);
    assert_eq!(admission.available_permits(), 1);
}

#[test]
fn sequential_exchanges_reuse_the_response_allocation() {
    let request = query();
    let mut answer = request.clone();
    answer.header.qr = true;
    let provider = Arc::new(MockProvider {
        response: frame(&answer),
        written: Arc::new(Mutex::new(Vec::new())),
    });
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
        },
        provider,
    )
    .with_idle_pool(1, Duration::from_secs(60));

    assert!(crate::test_runtime::run(backend.resolve(&request)).is_ok());
    let connection = backend.pool.take().unwrap();
    let allocation = connection.response_buffer.as_ptr();
    assert!(connection.response_buffer.capacity() >= frame(&answer).len() - 2);
    backend.pool.put(connection);

    assert!(crate::test_runtime::run(backend.resolve(&request)).is_ok());
    let connection = backend.pool.take().unwrap();
    assert_eq!(connection.response_buffer.as_ptr(), allocation);
    assert!(connection.response_buffer.is_empty());
    assert_eq!(backend.purge_expired_connections(), 0);
}
