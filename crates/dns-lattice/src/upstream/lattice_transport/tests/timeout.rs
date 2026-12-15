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
