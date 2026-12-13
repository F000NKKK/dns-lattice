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
use crate::upstream::{PipelinedStreamBackend, PoolConfig, encode_frame};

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
                PoolConfig::new().max_connections(1).max_in_flight(2),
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
            let first = query(41, "example.com");
            let second = query(42, "other.example");
            let (done, wait) = oneshot::channel();
            let server = async {
                let (mut reader, mut writer) = listener.accept().await.unwrap().split();
                let mut buffer = Vec::new();
                let mut first = read_message(&mut reader, &mut buffer).await;
                let mut second = read_message(&mut reader, &mut buffer).await;
                first.header.qr = true;
                second.header.qr = true;
                write_all(&mut writer, &encode_frame(&second).unwrap())
                    .await
                    .unwrap();
                write_all(&mut writer, &encode_frame(&first).unwrap())
                    .await
                    .unwrap();
                wait.await.unwrap();
            };
            let client = async {
                let (a, b) = async_lattice::join!(backend.query(&first), backend.query(&second));
                assert_eq!(a.unwrap().header.id, 41);
                assert_eq!(b.unwrap().header.id, 42);
                assert_eq!(backend.stats().connections_opened(), 1);
                done.send(()).unwrap();
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
    runtime.shutdown();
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
