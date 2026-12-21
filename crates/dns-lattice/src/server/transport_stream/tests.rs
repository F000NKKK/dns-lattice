use std::{sync::Arc, time::Instant};

use async_lattice::{io::write_all, native::Runtime, runtime::oneshot};
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, Rcode, RecordType, SplitDnsPolicy,
};
use transport_lattice::{
    NativeProvider,
    platform::{TcpBind, TcpConnector, TcpListener},
};

use super::*;
use crate::{engine::Resolver, upstream::encode_frame};

fn query(id: u16) -> Message {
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
            name: Name::from_ascii("example.com").unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    }
}

#[test]
fn native_server_reads_coalesced_frames_and_shuts_down() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(SplitDnsPolicy::builder().build()).build(),
            ));
            let (done, stop) = oneshot::channel();
            let server = handler.serve_transport_streams_until(
                &listener,
                &clock,
                NonZeroUsize::new(2).unwrap(),
                timeout,
                async {
                    stop.await.unwrap();
                },
            );
            let client = async {
                let (mut reader, mut writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                let mut data = encode_frame(&query(10)).unwrap();
                data.extend_from_slice(&encode_frame(&query(11)).unwrap());
                write_all(&mut writer, &data).await.unwrap();
                let mut frames = Frames::default();
                for id in [10, 11] {
                    let message = Message::decode(frames.next(&mut reader).await.unwrap()).unwrap();
                    assert_eq!(message.header.id, id);
                    assert_eq!(message.header.rcode, Rcode::ServFail);
                }
                done.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(server, client);
            result.unwrap();
        })
        .unwrap();
}

#[test]
fn partial_frame_expires_without_waiting_for_more_bytes() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(SplitDnsPolicy::builder().build()).build(),
            ));
            let (done, wait) = oneshot::channel();
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let result = handler
                    .serve_transport_stream(reader, writer, &clock, Duration::from_millis(50))
                    .await;
                assert!(matches!(result, Err(Error::Timeout)));
                done.send(()).unwrap();
            };
            let client = async {
                let (_reader, mut writer) = TcpConnector::connect(&provider, address)
                    .await
                    .unwrap()
                    .split();
                write_all(&mut writer, &[0, 100, 1]).await.unwrap();
                wait.await.unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn native_tcp_listener_releases_admission_when_a_served_peer_disconnects() {
    use crate::test_runtime::ManualExecutor;

    crate::test_runtime::run_with(|handle| async move {
        let provider = NativeProvider::new(handle.reactor().clone());
        let clock = ManualExecutor::new(handle);
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let handler = RequestHandler::new(Arc::new(
            Resolver::builder(SplitDnsPolicy::builder().build()).build(),
        ));
        let (stop, wait) = oneshot::channel();
        let server = handler.serve_transport_streams_until(
            &listener,
            &clock,
            NonZeroUsize::MIN,
            Duration::from_secs(60),
            async { wait.await.unwrap() },
        );
        let client = async {
            let (mut first_reader, mut first_writer) = TcpConnector::connect(&provider, address)
                .await
                .unwrap()
                .split();
            let first_query = query(10);
            write_all(&mut first_writer, &encode_frame(&first_query).unwrap())
                .await
                .unwrap();
            let mut first_frames = Frames::default();
            let answer =
                Message::decode(first_frames.next(&mut first_reader).await.unwrap()).unwrap();
            assert!(answer.header.qr);
            assert_eq!(answer.header.id, first_query.header.id);
            assert_eq!(answer.questions, first_query.questions);
            assert_eq!(answer.header.rcode, Rcode::ServFail);

            let (mut second_reader, mut second_writer) = TcpConnector::connect(&provider, address)
                .await
                .unwrap()
                .split();
            let second_query = query(11);
            write_all(&mut second_writer, &encode_frame(&second_query).unwrap())
                .await
                .unwrap();
            drop((first_reader, first_writer));

            // The test never advances the clock. Only peer disconnect can
            // release the permit for the queued connection.
            let mut second_frames = Frames::default();
            let answer =
                Message::decode(second_frames.next(&mut second_reader).await.unwrap()).unwrap();
            assert!(answer.header.qr);
            assert_eq!(answer.header.id, second_query.header.id);
            assert_eq!(answer.questions, second_query.questions);
            assert_eq!(answer.header.rcode, Rcode::ServFail);
            stop.send(()).unwrap();
        };
        let (result, ()) = async_lattice::join!(server, client);
        result.unwrap();
    });
}

#[test]
fn native_tcp_shutdown_does_not_admit_a_queued_peer_after_the_last_session() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    crate::test_runtime::run_with(|handle| async move {
        let provider = NativeProvider::new(handle.reactor().clone());
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();

        let accepted = AtomicUsize::new(0);
        let (ready, entered) = oneshot::channel();
        let (release, finish) = oneshot::channel();
        let (stop, shutdown) = oneshot::channel();
        let mut first_session = Some((ready, finish, stop));
        let server = serve_connections_until(
            &listener,
            NonZeroUsize::MIN,
            async { shutdown.await.unwrap() },
            |connection| {
                accepted.fetch_add(1, Ordering::Relaxed);
                let session = first_session.take();
                async move {
                    let _connection = connection;
                    if let Some((ready, finish, stop)) = session {
                        ready.send(()).unwrap();
                        finish.await.unwrap();
                        stop.send(()).unwrap();
                    }
                }
            },
        );
        let client = async {
            let first = TcpConnector::connect(&provider, address).await.unwrap();
            entered.await.unwrap();
            // The handshake completes while the only admitted session holds
            // capacity. The peer is waiting in the actual kernel backlog.
            let second = TcpConnector::connect(&provider, address).await.unwrap();
            release.send(()).unwrap();
            (first, second)
        };
        let (result, _peers) = async_lattice::join!(server, client);
        result.unwrap();
        assert_eq!(accepted.load(Ordering::Relaxed), 1);
    });
}
