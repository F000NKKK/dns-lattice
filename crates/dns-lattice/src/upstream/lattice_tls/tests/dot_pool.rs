use super::*;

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

#[test]
fn native_dot_invalid_query_does_not_open_or_discard_a_session() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingConnector {
        native: NativeProvider,
        attempts: Arc<AtomicUsize>,
    }

    impl TcpConnector for CountingConnector {
        type Connection = <NativeProvider as TcpConnector>::Connection;

        async fn connect(&self, remote: std::net::SocketAddr) -> io::Result<Self::Connection> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            self.native.connect(remote).await
        }
    }

    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let clock = Arc::new(handle.clone());
    let provider = NativeProvider::new(handle.reactor().clone());
    let (server_config, client_config) = configs();
    let attempts = Arc::new(AtomicUsize::new(0));
    let timeout = Duration::from_secs(5);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTlsBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: timeout,
                read_timeout: timeout,
            },
            CountingConnector {
                native: provider,
                attempts: Arc::clone(&attempts),
            },
            RustlsClient::new(client_config, "localhost".try_into().unwrap()),
            clock,
        )
        .with_sequential_pool(
            NonZeroUsize::MIN,
            Duration::from_secs(30),
            Duration::from_secs(60),
        );

        let request = query();
        let mut invalid = request.clone();
        invalid.questions.resize(5000, request.questions[0].clone());
        assert_eq!(invalid.encode().unwrap_err(), Error::MessageTooLong);
        let mut expected = request.clone();
        expected.header.qr = true;

        let peer = async {
            let (reader, writer) = listener.accept().await.unwrap().split();
            let mut session = RustlsServer::new(server_config)
                .accept(reader, writer)
                .await
                .unwrap();
            let mut frames = Frames::default();
            for _ in 0..2 {
                let received = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                assert_eq!(received, request);
                write_frame(&mut session, &expected.encode().unwrap())
                    .await
                    .unwrap();
            }
        };
        let client = async {
            assert_eq!(
                backend.resolve(&invalid).await.unwrap_err(),
                Error::MessageTooLong
            );
            assert_eq!(attempts.load(Ordering::SeqCst), 0);
            assert_eq!(backend.resolve(&request).await.unwrap(), expected);
            assert_eq!(
                backend.resolve(&invalid).await.unwrap_err(),
                Error::MessageTooLong
            );
            assert_eq!(backend.resolve(&request).await.unwrap(), expected);
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        };
        async_lattice::join!(peer, client);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
