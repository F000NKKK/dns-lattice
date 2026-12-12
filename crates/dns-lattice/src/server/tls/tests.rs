use super::*;
use crate::{
    engine::Resolver,
    server::{AsyncIoStreamListener, RequestHandler},
};
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, Rcode, RecordType, SplitDnsPolicy,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{PrivateKeyDer, ServerName};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Instant,
};

fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    #[cfg(feature = "tls-ring")]
    // Exercise the explicitly selected ring provider, which has no PQ groups.
    #[allow(deprecated)]
    let crypto = Arc::new(rustls::crypto::ring::default_provider());
    #[cfg(all(not(feature = "tls-ring"), feature = "tls-aws-lc"))]
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = cert.der().clone();
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    let server = ServerConfig::builder_with_provider(crypto.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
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
fn run(tokio: bool) {
    let (server_config, client_config) = configs();
    let listener = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let task = async move {
            let (raw, _) = listener.accept_raw().await.unwrap();
            let stream = TlsAcceptor::new(server_config)
                .accept(raw, Duration::from_secs(3))
                .await
                .unwrap();
            let resolver = Resolver::builder(SplitDnsPolicy::builder().build()).build();
            let handler = RequestHandler::new(Arc::new(resolver));
            assert!(
                handler
                    .serve_stream(stream, Duration::from_secs(3))
                    .await
                    .is_err()
            );
        };
        if tokio {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(task);
        } else {
            async_io::block_on(task);
        }
    });
    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let client =
        ClientConnection::new(client_config, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = StreamOwned::new(client, socket);
    for id in [1, 2] {
        let query = query(id);
        tls.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
        tls.write_all(&query).unwrap();
        tls.flush().unwrap();
        let mut prefix = [0; 2];
        tls.read_exact(&mut prefix).unwrap();
        let mut bytes = vec![0; u16::from_be_bytes(prefix) as usize];
        tls.read_exact(&mut bytes).unwrap();
        let response = Message::decode(&bytes).unwrap();
        assert_eq!(response.header.id, id);
        assert_eq!(response.header.rcode, Rcode::ServFail);
    }
    drop(tls);
    server.join().unwrap();
}
#[test]
fn accepts_tls_with_async_io_executor() {
    run(false);
}
#[test]
fn accepts_tls_with_tokio_executor() {
    run(true);
}
#[test]
fn incomplete_handshake_times_out() {
    let (server_config, _) = configs();
    let listener = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let start = Instant::now();
    let result = async_io::block_on(async {
        let (raw, _) = listener.accept_raw().await.unwrap();
        TlsAcceptor::new(server_config)
            .accept(raw, Duration::from_millis(100))
            .await
    });
    assert!(matches!(result, Err(Error::Timeout)));
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(socket);
}

#[test]
fn invalid_handshake_is_rejected() {
    let (server_config, _) = configs();
    let listener = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    socket.write_all(b"not a tls handshake").unwrap();
    let result = async_io::block_on(async {
        let (raw, _) = listener.accept_raw().await.unwrap();
        TlsAcceptor::new(server_config)
            .accept(raw, Duration::from_secs(2))
            .await
    });
    assert!(matches!(result, Err(Error::Tls(_))));
}
