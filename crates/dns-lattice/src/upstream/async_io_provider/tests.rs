use super::*;
use crate::upstream::{
    DatagramBackend, StreamBackend, TcpBackendConfig, UdpBackendConfig, UpstreamBackend,
};
use dns_lattice_model::{Class, Header, Message, Name, Opcode, Question, Rcode, RecordType};
use std::sync::Arc;

pub(super) fn query() -> Message {
    Message {
        header: Header {
            id: 71,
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

async fn udp_to_tcp_fallback() {
    // TCP and UDP have distinct port spaces. A TCP ephemeral port can
    // already be occupied by an unrelated UDP socket on Windows.
    let (tcp, udp, address) = (0..32)
        .find_map(|_| {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = tcp.local_addr().unwrap();
            match UdpSocket::bind(address) {
                Ok(udp) => Some((tcp, udp, address)),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    None
                }
                Err(error) => panic!("UDP bind failed: {error}"),
            }
        })
        .expect("could not reserve a shared TCP/UDP loopback port");
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let worker = std::thread::spawn(move || {
        let mut packet = [0; 4096];
        let (len, peer) = udp.recv_from(&mut packet).unwrap();
        let mut truncated = Message::decode(&packet[..len]).unwrap();
        truncated.header.qr = true;
        truncated.header.truncated = true;
        udp.send_to(&truncated.encode().unwrap(), peer).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match tcp.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::yield_now()
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        // Accepted sockets can inherit the listener's nonblocking state on
        // Windows and macOS, while this fixture uses blocking Read/Write.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut length = [0; 2];
        stream.read_exact(&mut length).unwrap();
        let mut frame = vec![0; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut frame).unwrap();
        let mut response = Message::decode(&frame).unwrap();
        response.header.qr = true;
        let bytes = response.encode().unwrap();
        stream
            .write_all(&(bytes.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();
    });
    let provider = Arc::new(AsyncIoProvider);
    let stream = StreamBackend::new(
        TcpBackendConfig {
            server: address,
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
        },
        provider.clone(),
    );
    let backend = DatagramBackend::new(
        UdpBackendConfig {
            server: address,
            timeout: Duration::from_secs(2),
            bind_addr: None,
        },
        provider,
        Arc::new(stream),
    );
    let result = backend.resolve(&query()).await.unwrap();
    assert!(result.header.qr);
    assert!(!result.header.truncated);
    worker.join().unwrap();
}

#[test]
fn fallback_works_on_async_io() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    async_io::block_on(udp_to_tcp_fallback());
}

#[tokio::test]
async fn fallback_works_on_tokio() {
    udp_to_tcp_fallback().await;
}

#[test]
fn zero_timeout_is_rejected_for_udp() {
    let provider = AsyncIoProvider;
    let result = async_io::block_on(DatagramProvider::connect(
        &provider,
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:53".parse().unwrap(),
        Duration::ZERO,
    ));
    assert!(matches!(result, Err(Error::Timeout)));
    let tcp = async_io::block_on(StreamProvider::connect(
        &provider,
        "127.0.0.1:53".parse().unwrap(),
        Duration::ZERO,
    ));
    assert!(matches!(tcp, Err(Error::Timeout)));
}
