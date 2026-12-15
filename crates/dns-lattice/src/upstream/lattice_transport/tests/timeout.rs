use async_lattice::runtime::timer::Clock;

use super::*;

#[test]
fn native_tcp_retires_only_after_three_consecutive_timeouts_without_replay() {
    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let provider = NativeProvider::new(handle.reactor().clone());
    let clock = Arc::new(crate::test_runtime::ManualExecutor::new(handle));
    let read_timeout = Duration::from_secs(2);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTcpBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: Duration::from_secs(5),
                read_timeout,
            },
            PoolConfig::new()
                .max_connections(1)
                .max_in_flight(1)
                .idle_timeout(Duration::from_secs(60)),
            provider,
            Arc::clone(&clock),
        )
        .unwrap();
        let steps = [
            ("warm.example", false),
            ("timeout-a.example", true),
            ("timeout-b.example", true),
            ("reset.example", false),
            ("timeout-c.example", true),
            ("timeout-d.example", true),
            ("timeout-e.example", true),
        ];
        let followup = query(11, "recovered.example");
        let (done, wait) = oneshot::channel();

        let server = async {
            let (mut reader, mut writer) = listener.accept().await.unwrap().split();
            let mut buffer = Vec::new();
            for (name, expire) in steps {
                let mut request = read_message(&mut reader, &mut buffer).await;
                assert_eq!(request.questions, query(11, name).questions);
                if expire {
                    clock.advance(read_timeout);
                } else {
                    request.header.qr = true;
                    write_all(&mut writer, &encode_frame(&request).unwrap())
                        .await
                        .unwrap();
                }
            }
            assert!(buffer.is_empty(), "the timed-out queries were not replayed");
            assert_eq!(reader.read_append(&mut buffer).await.unwrap(), 0);
            let (mut reader, mut writer) = listener.accept().await.unwrap().split();
            let mut request = read_message(&mut reader, &mut buffer).await;
            assert_eq!(request.questions, followup.questions);
            request.header.qr = true;
            write_all(&mut writer, &encode_frame(&request).unwrap())
                .await
                .unwrap();
            wait.await.unwrap();
        };
        let client = async {
            for (index, (name, expire)) in steps.into_iter().enumerate() {
                let request = query(11, name);
                let started = clock.now();
                let result = backend.resolve(&request).await;
                if expire {
                    assert_eq!(result.unwrap_err(), Error::Timeout, "{name}");
                    assert_eq!(clock.now() - started, read_timeout, "{name}");
                } else {
                    let mut expected = request;
                    expected.header.qr = true;
                    assert_eq!(result.unwrap(), expected);
                }
                let retired = index == steps.len() - 1;
                let stats = backend.pool_stats();
                assert_eq!(stats.connections_opened(), 1);
                assert_eq!(stats.connections_open(), u64::from(!retired));
                assert_eq!(stats.closed_error(), u64::from(retired));
                assert_eq!(stats.retries(), 0);
                assert_eq!(stats.in_flight(), 0);
            }
            let mut expected = followup.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&followup).await.unwrap(), expected);
            assert_eq!(backend.pool_stats().connections_opened(), 2);
            assert_eq!(backend.pool_stats().retries(), 0);
            done.send(()).unwrap();
        };
        async_lattice::join!(server, client);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_connect_deadline_drops_the_attempt_and_releases_admission() {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    struct StallFirst {
        native: NativeProvider,
        attempts: AtomicUsize,
        dropped: Arc<AtomicUsize>,
        started: Mutex<Option<oneshot::Sender<()>>>,
    }

    struct PendingConnect<'a>(&'a AtomicUsize);
    impl Drop for PendingConnect<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl TcpConnector for StallFirst {
        type Connection = <NativeProvider as TcpConnector>::Connection;

        async fn connect(&self, remote: std::net::SocketAddr) -> std::io::Result<Self::Connection> {
            if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                let _pending = PendingConnect(&self.dropped);
                self.started
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .send(())
                    .unwrap();
                std::future::pending::<()>().await;
            }
            TcpConnector::connect(&self.native, remote).await
        }
    }

    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let native = NativeProvider::new(handle.reactor().clone());
    let clock = Arc::new(crate::test_runtime::ManualExecutor::new(handle));
    let dropped = Arc::new(AtomicUsize::new(0));
    let deadline = Duration::from_secs(5);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&native, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (entered, observed) = oneshot::channel();
        let backend = TransportTcpBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: deadline,
                read_timeout: Duration::from_secs(2),
            },
            PoolConfig::new().max_connections(1).max_in_flight(1),
            StallFirst {
                native,
                attempts: AtomicUsize::new(0),
                dropped: Arc::clone(&dropped),
                started: Mutex::new(Some(entered)),
            },
            Arc::clone(&clock),
        )
        .unwrap();

        let request = query(11, "must-not-replay.example");
        let started = clock.now();
        async_lattice::join!(
            async {
                assert_eq!(backend.resolve(&request).await.unwrap_err(), Error::Timeout);
                assert_eq!(clock.now() - started, deadline);
            },
            async {
                observed.await.unwrap();
                assert_eq!(clock.now(), started);
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                clock.advance(deadline);
            }
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(backend.pool_stats().connections_opened(), 0);

        let next = query(42, "next.example");
        let (done, wait) = oneshot::channel();
        async_lattice::join!(
            async {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut received = read_message(&mut reader, &mut Vec::new()).await;
                assert_eq!(received.questions, next.questions);
                received.header.qr = true;
                write_all(&mut writer, &encode_frame(&received).unwrap())
                    .await
                    .unwrap();
                wait.await.unwrap();
            },
            async {
                let mut expected = next.clone();
                expected.header.qr = true;
                assert_eq!(backend.resolve(&next).await.unwrap(), expected);
                assert_eq!(backend.pool_stats().connections_opened(), 1);
                assert_eq!(backend.pool_stats().retries(), 0);
                done.send(()).unwrap();
            }
        );
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_ignores_an_unknown_response_id_until_the_original_query_times_out() {
    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let provider = NativeProvider::new(handle.reactor().clone());
    let clock = Arc::new(crate::test_runtime::ManualExecutor::new(handle));
    let read_timeout = Duration::from_secs(2);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTcpBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: Duration::from_secs(5),
                read_timeout,
            },
            PoolConfig::new().max_connections(1).max_in_flight(2),
            provider,
            Arc::clone(&clock),
        )
        .unwrap();
        let unanswered = query(17, "unanswered.example");
        let probe = query(18, "probe.example");
        let next = query(19, "after-timeout.example");
        let (seen, first_received) = oneshot::channel();
        let (done, wait) = oneshot::channel();

        let server = async {
            let (mut reader, mut writer) = listener.accept().await.unwrap().split();
            let mut buffer = Vec::new();
            let mut stray = read_message(&mut reader, &mut buffer).await;
            assert_eq!(stray.questions, unanswered.questions);
            seen.send(()).unwrap();
            let mut probe_reply = read_message(&mut reader, &mut buffer).await;
            assert_eq!(probe_reply.questions, probe.questions);

            stray.header.id = stray.header.id.wrapping_add(1);
            if stray.header.id == probe_reply.header.id {
                stray.header.id = stray.header.id.wrapping_add(1);
            }
            // TCP ordering makes completion of the probe a deterministic
            // witness that the preceding unmatched frame was processed.
            for reply in [&mut stray, &mut probe_reply] {
                reply.header.qr = true;
                write_all(&mut writer, &encode_frame(reply).unwrap())
                    .await
                    .unwrap();
            }
            let mut followup = read_message(&mut reader, &mut buffer).await;
            assert_eq!(followup.questions, next.questions);
            followup.header.qr = true;
            write_all(&mut writer, &encode_frame(&followup).unwrap())
                .await
                .unwrap();
            wait.await.unwrap();
        };
        let client = async {
            let started = clock.now();
            async_lattice::join!(
                async {
                    assert_eq!(
                        backend.resolve(&unanswered).await.unwrap_err(),
                        Error::Timeout
                    );
                    assert_eq!(clock.now() - started, read_timeout);
                },
                async {
                    first_received.await.unwrap();
                    let mut expected = probe.clone();
                    expected.header.qr = true;
                    assert_eq!(backend.resolve(&probe).await.unwrap(), expected);
                    let stats = backend.pool_stats();
                    assert_eq!(stats.unsolicited(), 1);
                    assert_eq!(stats.in_flight(), 1, "the first query is still pending");
                    clock.advance(read_timeout);
                }
            );
            let mut expected = next.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&next).await.unwrap(), expected);
            let stats = backend.pool_stats();
            assert_eq!(stats.connections_opened(), 1);
            assert_eq!(stats.connections_open(), 1);
            assert_eq!(stats.retries(), 0);
            assert_eq!(stats.in_flight(), 0);
            done.send(()).unwrap();
        };
        async_lattice::join!(server, client);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
