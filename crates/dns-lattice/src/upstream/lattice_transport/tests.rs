use std::{sync::Arc, time::Instant};

use async_lattice::{
    io::{AsyncRead, write_all},
    native::Runtime,
    runtime::oneshot,
};
use dns_lattice_model::{Class, Header, Message, Name, Opcode, Question, Rcode, RecordType};
use transport_lattice::{
    NativeProvider,
    platform::{TcpBind, TcpConnection, TcpListener},
};

use super::*;
use crate::upstream::{UpstreamBackend, encode_frame};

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

async fn read_message(reader: &mut impl AsyncRead, buffer: &mut Vec<u8>) -> Message {
    loop {
        if buffer.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if buffer.len() >= len + 2 {
                let message = Message::decode(&buffer[2..len + 2]).unwrap();
                buffer.drain(..len + 2);
                return message;
            }
        }
        buffer.reserve(8192);
        assert_ne!(reader.read_append(buffer).await.unwrap(), 0);
    }
}

#[test]
fn native_runtime_pipelines_two_dns_queries_on_one_tcp_connection() {
    native_reversed_tcp_batch(&[41, 42], None);
}

#[test]
fn native_tcp_demultiplexes_eight_reverse_order_answers_with_identical_client_ids() {
    native_reversed_tcp_batch(&[11; 8], None);
}

#[test]
fn native_tcp_wrong_question_fails_only_its_caller() {
    native_reversed_tcp_batch(&[11; 2], Some(RejectedReply::WrongQuestion));
}

#[test]
fn native_tcp_reflected_query_fails_only_its_caller() {
    native_reversed_tcp_batch(&[11; 2], Some(RejectedReply::ReflectedQuery));
}

#[test]
fn native_tcp_wrong_opcode_fails_only_its_caller() {
    native_reversed_tcp_batch(&[11; 2], Some(RejectedReply::WrongOpcode));
}

#[derive(Clone, Copy)]
enum RejectedReply {
    WrongQuestion,
    ReflectedQuery,
    WrongOpcode,
}

fn native_reversed_tcp_batch(ids: &[u16], rejected: Option<RejectedReply>) {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(1)
                    .max_in_flight(ids.len()),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let requests: Vec<_> = ids
                .iter()
                .enumerate()
                .map(|(i, &id)| query(id, &format!("q{i}.example")))
                .collect();
            let (done, wait) = oneshot::channel();
            let server = async {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::new();
                let mut inflight = Vec::new();
                let mut wire_ids = std::collections::HashSet::new();
                for _ in ids {
                    let request = read_message(&mut reader, &mut buffer).await;
                    assert!(
                        wire_ids.insert(request.header.id),
                        "wire ids must be unique"
                    );
                    inflight.push(request);
                }
                for mut response in inflight.into_iter().rev() {
                    let first_question = response.questions == requests[0].questions;
                    response.header.qr = true;
                    if first_question {
                        match rejected {
                            Some(RejectedReply::WrongQuestion) => {
                                response.questions[0].name =
                                    Name::from_ascii("unrelated.example").unwrap();
                            }
                            Some(RejectedReply::ReflectedQuery) => response.header.qr = false,
                            Some(RejectedReply::WrongOpcode) => {
                                response.header.opcode = Opcode::Notify
                            }
                            None => {}
                        }
                    }
                    write_all(&mut writer, &encode_frame(&response).unwrap())
                        .await
                        .unwrap();
                }
                if rejected.is_some() {
                    let mut probe = read_message(&mut reader, &mut buffer).await;
                    probe.header.qr = true;
                    write_all(&mut writer, &encode_frame(&probe).unwrap())
                        .await
                        .unwrap();
                }
                wait.await.unwrap();
            };
            let client = async {
                let answers = futures_util::future::join_all(
                    requests.iter().map(|request| backend.query(request)),
                )
                .await;
                for (i, (request, answer)) in requests.iter().zip(answers).enumerate() {
                    if i == 0 && rejected.is_some() {
                        assert!(matches!(answer, Err(Error::Transport(_))), "{answer:?}");
                    } else {
                        let answer = answer.unwrap();
                        assert_eq!(answer.header.id, request.header.id);
                        assert_eq!(answer.questions, request.questions);
                    }
                }
                if rejected.is_some() {
                    let probe = query(81, "reuse.example");
                    let answer = backend.query(&probe).await.unwrap();
                    assert_eq!(answer.header.id, 81);
                    assert_eq!(answer.questions, probe.questions);
                }
                let stats = backend.stats();
                assert_eq!(stats.connections_opened(), 1);
                assert_eq!(stats.unsolicited(), 0);
                assert_eq!(stats.retries(), 0);
                assert_eq!(stats.in_flight(), 0);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_reuses_a_connection_after_a_cancelled_query_gets_a_late_answer() {
    // At capacity one the replacement evicts the tombstone; the late frame
    // is counted as unsolicited but gets an allowance, not a connection reset.
    native_tcp_cancelled_query(1, 1);
    native_tcp_cancelled_query(2, 0);
}

fn native_tcp_cancelled_query(max_in_flight: usize, unsolicited: u64) {
    use std::{future::poll_fn, task::Poll};

    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(1)
                    .max_in_flight(max_in_flight),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let first = query(41, "cancelled.example");
            let second = query(41, "replacement.example");
            let third = query(41, "reused.example");
            let (seen, arrived) = oneshot::channel();
            let (done, wait) = oneshot::channel();
            let server = async {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::new();
                let mut late = read_message(&mut reader, &mut buffer).await;
                assert_eq!(late.questions, first.questions);
                seen.send(()).unwrap();
                let mut current = read_message(&mut reader, &mut buffer).await;
                assert_eq!(current.questions, second.questions);
                assert_ne!(late.header.id, current.header.id);
                late.header.qr = true;
                current.header.qr = true;
                // Both are valid replies, but the original caller is gone.
                for response in [&late, &current] {
                    write_all(&mut writer, &encode_frame(response).unwrap())
                        .await
                        .unwrap();
                }
                let mut reused = read_message(&mut reader, &mut buffer).await;
                assert_eq!(reused.questions, third.questions);
                reused.header.qr = true;
                write_all(&mut writer, &encode_frame(&reused).unwrap())
                    .await
                    .unwrap();
                wait.await.unwrap();
            };
            let client = async {
                let mut issued = Box::pin(backend.query(&first));
                let mut arrived = std::pin::pin!(arrived);
                poll_fn(|cx| {
                    assert!(issued.as_mut().poll(cx).is_pending());
                    match arrived.as_mut().poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(result) => {
                            result.unwrap();
                            Poll::Ready(())
                        }
                    }
                })
                .await;
                drop(issued);
                assert_eq!(backend.stats().in_flight(), 0);
                for request in [&second, &third] {
                    let mut expected = request.clone();
                    expected.header.qr = true;
                    assert_eq!(backend.query(request).await.unwrap(), expected);
                }
                let stats = backend.stats();
                assert_eq!(stats.connections_opened(), 1);
                assert_eq!(stats.unsolicited(), unsolicited);
                assert_eq!(stats.in_flight(), 0);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_one_shot_tcp_closes_each_socket_and_does_not_spawn_tasks() {
    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let provider = NativeProvider::new(handle.reactor().clone());
    let clock = Arc::new(crate::test_runtime::ManualExecutor::new(handle));
    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let backend = TransportTcpBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: Duration::from_secs(2),
                read_timeout: Duration::from_secs(2),
            },
            PoolConfig::disabled(),
            provider,
            Arc::clone(&clock),
        )
        .unwrap();
        assert_eq!(clock.task_count(), 0, "construction does not spawn tasks");
        let ids = [61, 62, 63];
        let server = async {
            for id in ids {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut answer = read_message(&mut reader, &mut Vec::new()).await;
                assert_eq!(
                    answer.header.id, id,
                    "single-use TCP keeps the original wire ID"
                );
                answer.header.qr = true;
                if id == 62 {
                    answer.header.id += 1;
                }
                write_all(&mut writer, &encode_frame(&answer).unwrap())
                    .await
                    .unwrap();
                let mut bytes = Vec::with_capacity(32);
                assert_eq!(
                    reader.read_append(&mut bytes).await.unwrap(),
                    0,
                    "no next query is sent on a single-use socket"
                );
            }
        };
        let client = async {
            for id in ids {
                let request = query(id, "example.com");
                let answer = backend.resolve(&request).await;
                if id == 62 {
                    assert!(matches!(answer, Err(Error::Transport(_))), "{answer:?}");
                } else {
                    let answer = answer.unwrap();
                    assert_eq!(answer.header.id, id);
                    assert_eq!(answer.questions, request.questions);
                }
            }
        };
        async_lattice::join!(server, client);
        assert_eq!(backend.pool_stats(), PoolStats::default());
        assert_eq!(clock.task_count(), 0, "no DNS worker was spawned");
    });
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn expired_connect_budget_does_not_open_a_socket() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let provider = NativeProvider::new(clock.reactor().clone());
    let opener = TransportTcpProvider::new(
        provider,
        clock,
        TcpBackendConfig {
            server: "127.0.0.1:1".parse().unwrap(),
            connect_timeout: Duration::ZERO,
            read_timeout: Duration::from_secs(1),
        },
    );
    let result = runtime
        .block_on_until(Instant::now() + Duration::from_secs(2), opener.open())
        .unwrap();
    assert!(matches!(result, Err(Error::Timeout)));
}

#[test]
fn native_udp_accepts_valid_answers_after_short_and_wrong_opcode_datagrams() {
    use transport_lattice::platform::{UdpBind, UdpSocket};

    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let udp = UdpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let backend = DatagramBackend::with_transport(
                UdpBackendConfig {
                    server: udp.local_addr().unwrap(),
                    timeout,
                    bind_addr: None,
                },
                PoolConfig::new().max_connections(1),
                provider,
                clock,
            )
            .unwrap();
            let server = async {
                for len in [Some(1), Some(11), None] {
                    let mut buffer = [0; 512];
                    let packet = udp.recv_from(&mut buffer).await.unwrap();
                    let mut reply = Message::decode(&buffer[..packet.len]).unwrap();
                    reply.header.qr = true;
                    let wire = reply.encode().unwrap();
                    if let Some(len) = len {
                        udp.send_to(&wire[..len], packet.peer).await.unwrap();
                    } else {
                        reply.header.opcode = Opcode::Notify;
                        udp.send_to(&reply.encode().unwrap(), packet.peer)
                            .await
                            .unwrap();
                    }
                    udp.send_to(&wire, packet.peer).await.unwrap();
                }
            };
            let client = async {
                for id in [42, 43, 44] {
                    let mut request = query(id, "example.com");
                    if id == 43 {
                        request.header.opcode = Opcode::Notify;
                    }
                    let mut expected = request.clone();
                    expected.header.qr = true;
                    assert_eq!(backend.resolve(&request).await.unwrap(), expected);
                }
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
}

#[test]
fn native_udp_retries_without_edns_then_falls_back_to_native_tcp() {
    native_truncated_udp_fallback(false, PoolConfig::new().max_connections(1));
}

#[test]
fn native_udp_then_truncated_tcp_does_not_retry_the_query() {
    native_truncated_udp_fallback(true, PoolConfig::new().max_connections(1));
}

#[test]
fn native_udp_falls_back_to_one_shot_tcp_when_pooling_is_disabled() {
    native_truncated_udp_fallback(false, PoolConfig::disabled());
}

#[test]
fn native_udp_rejects_truncated_one_shot_tcp_without_retry() {
    native_truncated_udp_fallback(true, PoolConfig::disabled());
}

/// Only for the UDP half of a test fixture whose ephemeral TCP half bound
/// successfully. Winsock can report WSAEACCES for an exclusive bind conflict.
fn paired_loopback_port_unavailable(error: &std::io::Error, windows: bool) -> bool {
    const WSAEACCES: i32 = 10013;
    error.kind() == std::io::ErrorKind::AddrInUse
        || (windows && error.raw_os_error() == Some(WSAEACCES))
}

#[test]
fn paired_loopback_selection_retries_only_an_unavailable_candidate() {
    use std::io::{Error, ErrorKind};

    for windows in [false, true] {
        assert!(paired_loopback_port_unavailable(
            &Error::from(ErrorKind::AddrInUse),
            windows
        ));
        assert!(!paired_loopback_port_unavailable(
            &Error::from(ErrorKind::PermissionDenied),
            windows
        ));
        assert!(!paired_loopback_port_unavailable(
            &Error::from(ErrorKind::AddrNotAvailable),
            windows
        ));
    }
    let wsaeacces = Error::from_raw_os_error(10013);
    assert!(paired_loopback_port_unavailable(&wsaeacces, true));
    assert!(!paired_loopback_port_unavailable(&wsaeacces, false));
}

fn native_truncated_udp_fallback(truncated_tcp: bool, pool: PoolConfig) {
    use transport_lattice::platform::{UdpBind, UdpSocket};

    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let mut pair = None;
            let mut last_collision = None;
            for _ in 0..8 {
                // Choose an ephemeral port that the OS already accepted for UDP.
                // A TCP-selected port is not necessarily bindable for UDP, and
                // successive TCP ports on Windows can all be unavailable there.
                let udp = UdpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                    .await
                    .expect("bind ephemeral DNS UDP loopback socket");
                let address = udp.local_addr().unwrap();
                match TcpBind::bind(&provider, address).await {
                    Ok(listener) => {
                        pair = Some((listener, address, udp));
                        break;
                    }
                    Err(error) if paired_loopback_port_unavailable(&error, cfg!(windows)) => {
                        last_collision = Some((address, error));
                    }
                    Err(error) => panic!("bind matching DNS TCP listener on {address}: {error}"),
                }
            }
            let (listener, address, udp) = pair.unwrap_or_else(|| {
                panic!("no TCP listener for eight UDP loopback candidates: {last_collision:?}")
            });
            let backend = DatagramBackend::with_transport(
                UdpBackendConfig {
                    server: address,
                    timeout,
                    bind_addr: None,
                },
                pool,
                provider,
                Arc::clone(&clock),
            )
            .unwrap()
            .with_edns_udp_payload_size(1232);
            let (done, wait) = oneshot::channel();
            let server = async {
                let mut buffer = [0; 512];
                let first = udp.recv_from(&mut buffer).await.unwrap();
                let mut rejected = Message::decode(&buffer[..first.len]).unwrap();
                assert!(rejected.edns().unwrap().is_some());
                rejected.header.qr = true;
                rejected.header.rcode = Rcode::FormErr;
                rejected.set_edns(None);
                udp.send_to(&rejected.encode().unwrap(), first.peer)
                    .await
                    .unwrap();
                let packet = udp.recv_from(&mut buffer).await.unwrap();
                assert_eq!(packet.peer, first.peer);
                let mut answer = Message::decode(&buffer[..packet.len]).unwrap();
                assert!(answer.edns().unwrap().is_none());
                answer.header.qr = true;
                answer.header.truncated = true;
                udp.send_to(&answer.encode().unwrap(), packet.peer)
                    .await
                    .unwrap();
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut answer = read_message(&mut reader, &mut Vec::new()).await;
                assert!(answer.edns().unwrap().is_none());
                answer.header.qr = true;
                answer.header.truncated = truncated_tcp;
                write_all(&mut writer, &encode_frame(&answer).unwrap())
                    .await
                    .unwrap();
                wait.await.unwrap();
            };
            let client = async {
                let result = backend.resolve(&query(99, "example.com")).await;
                if truncated_tcp {
                    assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
                } else {
                    let answer = result.unwrap();
                    assert_eq!(answer.header.id, 99);
                    assert!(answer.header.qr);
                    assert!(!answer.header.truncated);
                }
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
}

#[test]
fn native_udp_listener_serves_dns_without_external_runtime() {
    use crate::{
        engine::Resolver,
        server::{RequestHandler, TransportDatagramListener},
    };
    use dns_lattice_model::SplitDnsPolicy;
    use transport_lattice::platform::{ConnectedUdpSocket, UdpConnect};

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener =
                TransportDatagramListener::bind(&provider, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
            let client = UdpConnect::connect(
                &provider,
                "127.0.0.1:0".parse().unwrap(),
                listener.local_addr().unwrap(),
            )
            .await
            .unwrap();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(SplitDnsPolicy::builder().build()).build(),
            ));
            let server = async {
                handler.serve_datagram_once(&listener).await.unwrap();
            };
            let request = async {
                client
                    .send(&query(101, "example.com").encode().unwrap())
                    .await
                    .unwrap();
                let mut buffer = [0; 512];
                let response = client.recv(&mut buffer).await.unwrap();
                assert!(!response.truncated);
                let message = Message::decode(&buffer[..response.len]).unwrap();
                assert_eq!(message.header.id, 101);
                assert_eq!(message.header.rcode, Rcode::ServFail);
            };
            async_lattice::join!(server, request);
        })
        .unwrap();
}

#[test]
fn native_tcp_rejects_truncation_without_retrying_the_connection() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(3);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new().max_connections(1),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let (done, wait) = oneshot::channel();
            let server = async {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut answer = read_message(&mut reader, &mut Vec::new()).await;
                answer.header.qr = true;
                answer.header.truncated = true;
                write_all(&mut writer, &encode_frame(&answer).unwrap())
                    .await
                    .unwrap();
                wait.await.unwrap();
            };
            let client = async {
                let outcome = backend.query(&query(99, "example.com")).await;
                assert!(matches!(outcome, Err(Error::Transport(_))), "{outcome:?}");
                assert_eq!(backend.stats().connections_opened(), 1);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn native_tcp_retries_query_once_when_previously_working_peer_closes() {
    native_tcp_retry_after_peer_close(Opcode::Query);
}

#[test]
fn native_tcp_does_not_replay_notify_when_previously_working_peer_closes() {
    native_tcp_retry_after_peer_close(Opcode::Notify);
}

fn native_tcp_retry_after_peer_close(opcode: Opcode) {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new().max_connections(1).max_in_flight(1),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let warmup = query(17, "warm.example");
            let mut interrupted = query(17, "interrupted.example");
            interrupted.header.opcode = opcode;
            let followup = query(17, "followup.example");
            let (finished, wait) = oneshot::channel();

            let server = async {
                {
                    let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                    let mut buffer = Vec::new();
                    let mut warm = read_message(&mut reader, &mut buffer).await;
                    assert_eq!(warm.questions, warmup.questions);
                    warm.header.qr = true;
                    write_all(&mut writer, &encode_frame(&warm).unwrap())
                        .await
                        .unwrap();
                    let request = read_message(&mut reader, &mut buffer).await;
                    assert_eq!(request.questions, interrupted.questions);
                    assert_eq!(request.header.opcode, opcode);
                    // Close only after the request has reached the peer, without a reply.
                }
                if opcode == Opcode::Query {
                    let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                    let mut buffer = Vec::new();
                    for expected in [&interrupted, &followup] {
                        let mut request = read_message(&mut reader, &mut buffer).await;
                        assert_eq!(request.questions, expected.questions);
                        assert_eq!(request.header.opcode, Opcode::Query);
                        request.header.qr = true;
                        write_all(&mut writer, &encode_frame(&request).unwrap())
                            .await
                            .unwrap();
                    }
                    wait.await.unwrap();
                }
            };
            let client = async {
                let warmed = backend.query(&warmup).await.unwrap();
                assert_eq!(warmed.header.id, warmup.header.id);
                assert_eq!(warmed.questions, warmup.questions);

                let result = backend.query(&interrupted).await;
                if opcode == Opcode::Query {
                    let retried = result.unwrap();
                    assert_eq!(retried.header.id, interrupted.header.id);
                    assert_eq!(retried.questions, interrupted.questions);
                    let reused = backend.query(&followup).await.unwrap();
                    assert_eq!(reused.header.id, followup.header.id);
                    assert_eq!(reused.questions, followup.questions);
                    assert_eq!(backend.stats().connections_opened(), 2);
                    assert_eq!(backend.stats().retries(), 1);
                    finished.send(()).unwrap();
                } else {
                    assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
                    assert_eq!(backend.stats().connections_opened(), 1);
                    assert_eq!(backend.stats().retries(), 0);
                }
                assert_eq!(backend.stats().in_flight(), 0);
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_idle_reaper_closes_the_socket_without_another_query() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(5);
    let idle = Duration::from_secs(1);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(1)
                    .max_in_flight(1)
                    .idle_timeout(idle)
                    .max_lifetime(None),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let first = query(9, "first.example");
            let second = query(9, "second.example");
            let (closed, observed_close) = oneshot::channel();
            let (done, finished) = oneshot::channel();

            let server = async {
                {
                    let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                    let mut buffer = Vec::with_capacity(8192);
                    let mut message = read_message(&mut reader, &mut buffer).await;
                    assert_eq!(message.questions, first.questions);
                    message.header.qr = true;
                    let reply_started = Instant::now();
                    write_all(&mut writer, &encode_frame(&message).unwrap())
                        .await
                        .unwrap();

                    // Neither the peer nor the caller closes this connection.
                    // A second acquire would hide a missing maintenance wakeup.
                    assert_eq!(reader.read_append(&mut buffer).await.unwrap(), 0);
                    assert!(reply_started.elapsed() >= idle);
                    closed.send(()).unwrap();
                }
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut message = read_message(&mut reader, &mut Vec::new()).await;
                assert_eq!(message.questions, second.questions);
                message.header.qr = true;
                write_all(&mut writer, &encode_frame(&message).unwrap())
                    .await
                    .unwrap();
                finished.await.unwrap();
            };
            let client = async {
                let answer = backend.query(&first).await.unwrap();
                assert_eq!(answer.header.id, first.header.id);
                assert_eq!(answer.questions, first.questions);
                observed_close.await.unwrap();
                let stats = backend.stats();
                assert_eq!(stats.connections_open(), 0);
                assert_eq!(stats.closed_idle(), 1);
                assert_eq!(stats.connections_opened(), 1);

                let response = backend.query(&second).await.unwrap();
                assert_eq!(response.header.id, second.header.id);
                assert_eq!(response.questions, second.questions);
                assert_eq!(backend.stats().connections_opened(), 2);
                assert_eq!(backend.stats().retries(), 0);
                assert_eq!(backend.stats().in_flight(), 0);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_busy_connection_survives_idle_window_and_starts_a_fresh_one() {
    native_tcp_activity_defers_idle_close(None);
}

#[test]
fn native_tcp_activity_defers_idle_close_with_a_lifetime() {
    native_tcp_activity_defers_idle_close(Some(Duration::from_secs(30)));
}

fn native_tcp_activity_defers_idle_close(lifetime: Option<Duration>) {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(9);
    let idle = Duration::from_secs(2);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(1)
                    .max_in_flight(2)
                    .idle_timeout(idle)
                    .max_lifetime(lifetime),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let first = query(17, "slow.example");
            let second = query(21, "next.example");
            let third = query(25, "idle-refresh.example");
            let (ready, start_second) = oneshot::channel();

            let server = async {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::with_capacity(8192);
                let mut first_request = read_message(&mut reader, &mut buffer).await;
                assert_eq!(first_request.questions, first.questions);

                // Keep the first request in flight past a full idle interval.
                // The next acquire sweeps again even if the janitor has no
                // idle timer set for this busy entry.
                clock
                    .reactor()
                    .sleep_until(Instant::now() + idle + Duration::from_millis(100))
                    .await;
                ready.send(()).unwrap();
                let mut second_request = read_message(&mut reader, &mut buffer).await;
                assert_eq!(second_request.questions, second.questions);
                assert_ne!(first_request.header.id, second_request.header.id);

                second_request.header.qr = true;
                write_all(&mut writer, &encode_frame(&second_request).unwrap())
                    .await
                    .unwrap();
                first_request.header.qr = true;
                let final_reply = Instant::now();
                write_all(&mut writer, &encode_frame(&first_request).unwrap())
                    .await
                    .unwrap();

                // Reuse during the first idle window, on this same socket.
                let mut refresh = read_message(&mut reader, &mut buffer).await;
                assert_eq!(refresh.questions, third.questions);
                assert!(final_reply.elapsed() < idle);
                refresh.header.qr = true;
                let refreshed_at = Instant::now();
                write_all(&mut writer, &encode_frame(&refresh).unwrap())
                    .await
                    .unwrap();

                // The old idle deadline must not retire the refreshed socket.
                clock
                    .reactor()
                    .sleep_until(final_reply + idle + Duration::from_millis(100))
                    .await;
                let stats = backend.stats();
                assert_eq!(stats.connections_open(), 1);
                assert_eq!(stats.in_flight(), 0);
                assert_eq!(stats.closed_idle(), 0);

                // No additional acquire should be necessary to retire it.
                assert_eq!(reader.read_append(&mut buffer).await.unwrap(), 0);
                assert!(refreshed_at.elapsed() >= idle);
            };

            let slow = async {
                let reply = backend.query(&first).await.unwrap();
                assert_eq!(reply.header.id, first.header.id);
                assert_eq!(reply.questions, first.questions);
            };
            let next = async {
                start_second.await.unwrap();
                let stats = backend.stats();
                assert_eq!(stats.in_flight(), 1);
                assert_eq!(stats.connections_open(), 1);
                assert_eq!(stats.closed_idle(), 0);
                let reply = backend.query(&second).await.unwrap();
                assert_eq!(reply.header.id, second.header.id);
                assert_eq!(reply.questions, second.questions);
            };
            let client = async {
                async_lattice::join!(slow, next);
                assert_eq!(backend.stats().in_flight(), 0);
                clock.reactor().sleep_until(Instant::now() + idle / 2).await;
                let reply = backend.query(&third).await.unwrap();
                assert_eq!(reply.header.id, third.header.id);
                assert_eq!(reply.questions, third.questions);
            };
            async_lattice::join!(server, client);
            let stats = backend.stats();
            assert_eq!(stats.in_flight(), 0);
            assert_eq!(stats.connections_open(), 0);
            assert_eq!(stats.connections_opened(), 1);
            assert_eq!(stats.closed_idle(), 1);
            assert_eq!(stats.retries(), 0);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_lifetime_rotates_the_connection_without_interrupting_a_live_query() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(8);
    let lifetime = Duration::from_secs(2);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(1)
                    .max_in_flight(2)
                    .idle_timeout(timeout)
                    .max_lifetime(Some(lifetime)),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let old = query(17, "old.example");
            let new = query(21, "replacement.example");
            let (ready, start_replacement) = oneshot::channel();

            let server = async {
                let (mut old_reader, mut old_writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::with_capacity(8192);
                let mut old_request = read_message(&mut old_reader, &mut buffer).await;
                assert_eq!(old_request.questions, old.questions);

                clock
                    .reactor()
                    .sleep_until(Instant::now() + lifetime + Duration::from_millis(100))
                    .await;
                ready.send(()).unwrap();
                // Require a second physical TCP connection. The first is
                // still held open for its old lease, not for new requests.
                let (mut new_reader, mut new_writer) = listener.accept().await.unwrap().split();
                let mut new_request = read_message(&mut new_reader, &mut buffer).await;
                assert_eq!(new_request.questions, new.questions);
                let stats = backend.stats();
                assert_eq!(stats.connections_open(), 2);
                assert_eq!(stats.closed_lifetime(), 0);

                new_request.header.qr = true;
                write_all(&mut new_writer, &encode_frame(&new_request).unwrap())
                    .await
                    .unwrap();
                old_request.header.qr = true;
                write_all(&mut old_writer, &encode_frame(&old_request).unwrap())
                    .await
                    .unwrap();
                assert_eq!(old_reader.read_append(&mut buffer).await.unwrap(), 0);
                assert_eq!(backend.stats().connections_open(), 1);
            };

            let live = async {
                let reply = backend.query(&old).await.unwrap();
                assert_eq!(reply.header.id, old.header.id);
                assert_eq!(reply.questions, old.questions);
                assert_eq!(backend.stats().closed_lifetime(), 1);
            };
            let replacement = async {
                start_replacement.await.unwrap();
                let reply = backend.query(&new).await.unwrap();
                assert_eq!(reply.header.id, new.header.id);
                assert_eq!(reply.questions, new.questions);
            };
            let client = async {
                async_lattice::join!(live, replacement);
            };
            async_lattice::join!(server, client);
            let stats = backend.stats();
            assert_eq!(stats.in_flight(), 0);
            assert_eq!(stats.connections_opened(), 2);
            assert_eq!(stats.closed_lifetime(), 1);
            assert_eq!(stats.closed_idle(), 0);
            assert_eq!(stats.retries(), 0);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_closes_an_unanswered_request_after_the_capped_drain_grace() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let io_timeout = Duration::from_secs(12);
    let lifetime = Duration::from_secs(2);
    // Without the cap the standard five-second grace ends after this bound.
    let budget = Duration::from_millis(6500);
    runtime
        .block_on_until(Instant::now() + budget, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(1)
                    .max_in_flight(1)
                    .idle_timeout(io_timeout)
                    .max_lifetime(Some(lifetime)),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: io_timeout,
                        read_timeout: io_timeout,
                    },
                ),
                io_timeout,
                io_timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let mut stalled = query(17, "stalled.example");
            stalled.header.opcode = Opcode::Notify;
            let followup = query(21, "fresh.example");

            let server = async {
                let (mut reader, _writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::with_capacity(8192);
                let request = read_message(&mut reader, &mut buffer).await;
                assert_eq!(request.questions, stalled.questions);
                assert_eq!(request.header.opcode, Opcode::Notify);
                let received = Instant::now();

                clock
                    .reactor()
                    .sleep_until(received + lifetime + Duration::from_millis(100))
                    .await;
                let stats = backend.stats();
                assert_eq!(stats.connections_open(), 1);
                assert_eq!(stats.in_flight(), 1);
                assert_eq!(stats.closed_lifetime(), 0);

                // Keep both peer halves alive and never reply. EOF must be
                // caused by the pool, not another acquire or an I/O timeout.
                assert_eq!(reader.read_append(&mut buffer).await.unwrap(), 0);
                assert!(
                    received.elapsed() >= 2 * lifetime - Duration::from_millis(500),
                    "closed before capped drain grace: {:?}",
                    received.elapsed()
                );

                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut request = read_message(&mut reader, &mut buffer).await;
                assert_eq!(request.questions, followup.questions);
                request.header.qr = true;
                write_all(&mut writer, &encode_frame(&request).unwrap())
                    .await
                    .unwrap();
            };
            let client = async {
                let result = backend.query(&stalled).await;
                assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
                let stats = backend.stats();
                assert_eq!(stats.connections_open(), 0);
                assert_eq!(stats.in_flight(), 0);
                assert_eq!(stats.closed_lifetime(), 1);
                assert_eq!(stats.connections_opened(), 1);

                // The only admission permit must be available again.
                let reply = backend.query(&followup).await.unwrap();
                assert_eq!(reply.header.id, followup.header.id);
                assert_eq!(reply.questions, followup.questions);
                assert_eq!(backend.stats().connections_opened(), 2);
                assert_eq!(backend.stats().retries(), 0);
                assert_eq!(backend.stats().closed_idle(), 0);
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

#[test]
fn native_tcp_closes_an_unused_scale_up_socket_while_another_is_busy() {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let timeout = Duration::from_secs(8);
    let idle = Duration::from_secs(1);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = PipelinedStreamBackend::new(
                PoolConfig::new()
                    .max_connections(2)
                    .max_in_flight(4)
                    .idle_timeout(idle)
                    .max_lifetime(Some(Duration::from_secs(30))),
                TransportTcpProvider::new(
                    provider,
                    Arc::clone(&clock),
                    TcpBackendConfig {
                        server: address,
                        connect_timeout: timeout,
                        read_timeout: timeout,
                    },
                ),
                timeout,
                timeout,
                "tcp",
                &address.to_string(),
                Arc::clone(&clock),
            )
            .unwrap();
            let first = query(17, "busy.example");
            let second = query(21, "scale-up.example");
            let (start_scale_up, scale_up) = oneshot::channel();

            let server = async {
                let (mut busy_reader, mut busy_writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::with_capacity(8192);
                let mut busy = read_message(&mut busy_reader, &mut buffer).await;
                assert_eq!(busy.questions, first.questions);

                clock
                    .reactor()
                    .sleep_until(Instant::now() + idle + Duration::from_millis(100))
                    .await;
                assert_eq!(backend.stats().connections_open(), 1);
                start_scale_up.send(()).unwrap();
                // This lease goes to the first socket and also starts an
                // unused second connection. Neither lease is released yet.
                let mut trigger = read_message(&mut busy_reader, &mut buffer).await;
                assert_eq!(trigger.questions, second.questions);
                let (mut spare, _peer_writer) = listener.accept().await.unwrap().split();
                let accepted = Instant::now();
                assert_eq!(spare.read_append(&mut buffer).await.unwrap(), 0);
                assert!(accepted.elapsed() >= idle - Duration::from_millis(250));
                let stats = backend.stats();
                assert_eq!(stats.connections_open(), 1);
                assert_eq!(stats.in_flight(), 2);
                assert_eq!(stats.closed_idle(), 1);
                assert_eq!(stats.closed_lifetime(), 0);

                for reply in [&mut busy, &mut trigger] {
                    reply.header.qr = true;
                    write_all(&mut busy_writer, &encode_frame(reply).unwrap())
                        .await
                        .unwrap();
                }
            };
            let first_query = async {
                let reply = backend.query(&first).await.unwrap();
                assert_eq!(reply.header.id, first.header.id);
                assert_eq!(reply.questions, first.questions);
            };
            let second_query = async {
                scale_up.await.unwrap();
                let reply = backend.query(&second).await.unwrap();
                assert_eq!(reply.header.id, second.header.id);
                assert_eq!(reply.questions, second.questions);
            };
            let client = async { async_lattice::join!(first_query, second_query) };
            async_lattice::join!(server, client);
            assert_eq!(backend.stats().connections_opened(), 2);
            assert_eq!(backend.stats().retries(), 0);
            assert_eq!(backend.stats().in_flight(), 0);
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}

mod framing;
mod retry;
mod timeout;
