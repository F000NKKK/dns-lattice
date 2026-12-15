use super::*;

#[test]
fn native_tcp_retries_on_a_fresh_socket_even_with_another_warm_socket() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let provider = NativeProvider::new(clock.reactor().clone());

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTcpBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(5),
            },
            PoolConfig::new().max_connections(2).max_in_flight(1),
            provider,
            clock,
        )
        .unwrap();
        let warm_left = query(17, "warm-a.example");
        let warm_right = query(18, "warm-b.example");
        let request = query(19, "retry.example");
        let (finished, wait) = oneshot::channel();

        let server = async {
            let (mut lr, mut lw) = listener.accept().await.unwrap().split();
            let (mut rr, mut rw) = listener.accept().await.unwrap().split();
            let mut lb = Vec::new();
            let mut rb = Vec::new();
            // Neither warmup can free its lease until both reached the peer.
            let (mut left, mut right) = async_lattice::join!(
                read_message(&mut lr, &mut lb),
                read_message(&mut rr, &mut rb)
            );
            assert_ne!(left.questions, right.questions);
            left.header.qr = true;
            right.header.qr = true;
            write_all(&mut lw, &encode_frame(&left).unwrap())
                .await
                .unwrap();
            write_all(&mut rw, &encode_frame(&right).unwrap())
                .await
                .unwrap();

            let (interrupted, left_closed) = async_lattice::select! {
                first = read_message(&mut lr, &mut lb) => (first, true),
                first = read_message(&mut rr, &mut rb) => (first, false),
            };
            assert_eq!(interrupted.questions, request.questions);
            // Close the socket that received the query, keeping the other
            // established socket alive as a tempting but invalid retry target.
            let (mut idle_reader, _idle_writer) = if left_closed {
                drop((lr, lw));
                (rr, rw)
            } else {
                drop((rr, rw));
                (lr, lw)
            };
            let mut stray = Vec::with_capacity(8192);
            let fresh = async_lattice::select! {
                socket = listener.accept() => socket.unwrap(),
                bytes = idle_reader.read_append(&mut stray) =>
                    panic!("expected a fresh connection, got activity on the idle socket: {bytes:?}"),
            };
            let (mut reader, mut writer) = fresh.split();
            let mut retried = read_message(&mut reader, &mut Vec::new()).await;
            assert_eq!(retried.questions, request.questions);
            retried.header.qr = true;
            write_all(&mut writer, &encode_frame(&retried).unwrap())
                .await
                .unwrap();
            wait.await.unwrap();
        };
        let client = async {
            let (left, right) =
                async_lattice::join!(backend.resolve(&warm_left), backend.resolve(&warm_right));
            for (reply, mut expected) in [(left, warm_left.clone()), (right, warm_right.clone())] {
                expected.header.qr = true;
                assert_eq!(reply.unwrap(), expected);
            }
            assert_eq!(backend.pool_stats().connections_open(), 2);

            let mut expected = request.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&request).await.unwrap(), expected);
            let stats = backend.pool_stats();
            assert_eq!(stats.connections_opened(), 3);
            assert_eq!(stats.retries(), 1);
            assert_eq!(stats.in_flight(), 0);
            finished.send(()).unwrap();
        };
        async_lattice::join!(server, client);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
