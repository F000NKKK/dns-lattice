use async_lattice::io::AsyncRead;

use super::*;

#[test]
fn native_dot_reports_transport_when_loopback_peer_closes_before_tls() {
    check_handshake_failure(false);
}

#[test]
fn native_dot_reports_tls_when_loopback_certificate_is_untrusted() {
    check_handshake_failure(true);
}

fn check_handshake_failure(untrusted: bool) {
    for pipelined in [false, true] {
        let mut runtime = Runtime::new().unwrap();
        let clock = Arc::new(runtime.handle());
        let (server_config, trusted) = configs();
        // Both independently created certificates name localhost. The
        // untrusted case only differs by its trust store, not its SNI.
        let client_config = if untrusted { configs().1 } else { trusted };
        let timeout = Duration::from_secs(5);
        runtime
            .block_on_until(Instant::now() + timeout, async {
                let provider = NativeProvider::new(clock.reactor().clone());
                let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let config = TcpBackendConfig {
                    server: listener.local_addr().unwrap(),
                    connect_timeout: timeout,
                    read_timeout: timeout,
                };
                let handshake = RustlsClient::new(client_config, "localhost".try_into().unwrap());
                let peer = async {
                    let (mut reader, writer) = listener.accept().await.unwrap().split();
                    if untrusted {
                        assert!(
                            RustlsServer::new(server_config)
                                .accept(reader, writer)
                                .await
                                .is_err()
                        );
                    } else {
                        // Observe the client's first write before closing,
                        // isolating this failure from the TCP connect itself.
                        let mut hello = Vec::with_capacity(4096);
                        assert_ne!(reader.read_append(&mut hello).await.unwrap(), 0);
                    }
                };
                let client = async {
                    if pipelined {
                        TransportPipelinedTlsProvider::new(config, provider, handshake, clock)
                            .open()
                            .await
                            .map(|_| ())
                    } else {
                        TransportTlsBackend::new(config, provider, handshake, clock)
                            .resolve(&query())
                            .await
                            .map(|_| ())
                    }
                };
                let ((), result) = async_lattice::join!(peer, client);
                if untrusted {
                    assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
                } else {
                    assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
                }
            })
            .unwrap();
    }
}

#[test]
fn native_dot_handshake_timeout_releases_its_only_session_slot() {
    check_handshake_releases_slot(false);
}

#[test]
fn native_dot_handshake_cancellation_releases_its_only_session_slot() {
    check_handshake_releases_slot(true);
}

fn check_handshake_releases_slot(cancel: bool) {
    use async_lattice::runtime::oneshot;
    use futures_util::future::{Either, select};

    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let provider = NativeProvider::new(handle.reactor().clone());
    let clock = Arc::new(crate::test_runtime::ManualExecutor::new(handle));
    let (server_config, client_config) = configs();
    let connect_budget = Duration::from_secs(2);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTlsBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: connect_budget,
                read_timeout: Duration::from_secs(5),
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
        let mut next = first.clone();
        next.header.id += 1;
        let (seen_hello, wait_for_hello) = oneshot::channel();

        let peer = async {
            {
                let (mut reader, _writer) = listener.accept().await.unwrap().split();
                let mut hello = Vec::with_capacity(4096);
                assert_ne!(reader.read_append(&mut hello).await.unwrap(), 0);
                if cancel {
                    seen_hello.send(()).unwrap();
                } else {
                    clock.advance(connect_budget);
                }
                // The peer never replies during authentication and leaves its
                // write half open. The client must close the original socket.
                loop {
                    hello.clear();
                    if reader.read_append(&mut hello).await.unwrap() == 0 {
                        break;
                    }
                }
            }

            let (reader, writer) = listener.accept().await.unwrap().split();
            let mut session = RustlsServer::new(server_config)
                .accept(reader, writer)
                .await
                .unwrap();
            let mut frames = Frames::default();
            let mut answer = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
            assert_eq!(answer, next, "only the follow-up reaches authenticated DNS");
            answer.header.qr = true;
            write_frame(&mut session, &answer.encode().unwrap())
                .await
                .unwrap();
        };
        let client = async {
            let start = clock.now();
            if cancel {
                match select(backend.resolve(&first), wait_for_hello).await {
                    Either::Right((Ok(()), pending_request)) => drop(pending_request),
                    _ => panic!("the first request must still be authenticating"),
                }
                assert_eq!(
                    clock.now(),
                    start,
                    "no deadline expired before cancellation"
                );
            } else {
                assert_eq!(backend.resolve(&first).await.unwrap_err(), Error::Timeout);
                assert_eq!(clock.now() - start, connect_budget);
            }
            let mut expected = next.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&next).await.unwrap(), expected);
        };
        async_lattice::join!(peer, client);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
