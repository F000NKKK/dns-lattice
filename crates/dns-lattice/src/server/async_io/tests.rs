use super::*;
use crate::engine::Resolver;
use crate::server::RequestHandler;
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, Rcode, RecordType, SplitDnsPolicy,
};
use std::{
    io::{Read, Write},
    net::{TcpStream, UdpSocket},
    sync::Arc,
    time::Duration,
};

fn handler() -> RequestHandler {
    RequestHandler::new(Arc::new(
        Resolver::builder(SplitDnsPolicy::builder().build()).build(),
    ))
}
fn query(id: u16) -> Vec<u8> {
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
    .encode()
    .unwrap()
}
fn run_server(
    tokio: bool,
    task: impl Future<Output = ()> + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        if tokio {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(task);
        } else {
            async_io::block_on(task);
        }
    })
}
fn run_roundtrip(tokio: bool) {
    let udp = AsyncIoDatagramListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = udp.local_addr().unwrap();
    let thread = run_server(tokio, async move {
        handler().serve_datagram_once(&udp).await.unwrap();
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.send_to(&query(12), address).unwrap();
    let mut bytes = [0; 512];
    let (len, _) = client.recv_from(&mut bytes).unwrap();
    let response = Message::decode(&bytes[..len]).unwrap();
    assert_eq!(response.header.id, 12);
    assert_eq!(response.header.rcode, Rcode::ServFail);
    thread.join().unwrap();

    let tcp = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = tcp.local_addr().unwrap();
    let thread = run_server(tokio, async move {
        let (stream, _) = tcp.accept().await.unwrap();
        // Connection close ends the server loop as an I/O error.
        assert!(
            handler()
                .serve_stream(stream, Duration::from_secs(3))
                .await
                .is_err()
        );
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    for id in [13, 14] {
        let data = query(id);
        client
            .write_all(&(data.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&data).unwrap();
        let mut prefix = [0; 2];
        client.read_exact(&mut prefix).unwrap();
        let mut data = vec![0; u16::from_be_bytes(prefix) as usize];
        client.read_exact(&mut data).unwrap();
        let response = Message::decode(&data).unwrap();
        assert_eq!(response.header.id, id);
        assert_eq!(response.header.rcode, Rcode::ServFail);
    }
    drop(client);
    thread.join().unwrap();
}
#[test]
fn loopback_with_async_io_executor() {
    run_roundtrip(false);
}
#[test]
fn loopback_with_tokio_executor() {
    run_roundtrip(true);
}
