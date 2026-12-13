use super::*;
use crate::upstream::{StreamBackend, TcpBackendConfig, UpstreamBackend};
use dns_lattice_model::{Class, Header, Message, Name, Opcode, Question, Rcode, RecordType};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};

fn configs() -> (ServerConfig, ClientConfig) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert: CertificateDer<'static> = cert.der().clone();
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    #[cfg(feature = "tls-ring")]
    // Exercise the explicitly selected ring provider, which has no PQ groups.
    #[allow(deprecated)]
    let crypto = Arc::new(rustls::crypto::ring::default_provider());
    #[cfg(all(not(feature = "tls-ring"), feature = "tls-aws-lc"))]
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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
    (server, client)
}
fn query() -> Message {
    Message {
        header: Header {
            id: 12,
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
async fn exercise(server_name: &'static str, should_succeed: bool) {
    let (server_config, client_config) = configs();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, socket);
        let mut header = [0; 2];
        if stream.read_exact(&mut header).is_err() {
            return;
        }
        let mut body = vec![0; usize::from(u16::from_be_bytes(header))];
        stream.read_exact(&mut body).unwrap();
        let mut answer = Message::decode(&body).unwrap();
        answer.header.qr = true;
        let bytes = answer.encode().unwrap();
        stream
            .write_all(&(bytes.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();
        stream.flush().unwrap();
    });
    let tls = TlsStreamProvider::new(
        Arc::new(AsyncIoProvider),
        Arc::new(client_config),
        ServerName::try_from(server_name).unwrap(),
    );
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: addr,
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
        },
        Arc::new(tls),
    );
    let result = backend.resolve(&query()).await;
    if should_succeed {
        assert!(result.unwrap().header.qr);
    } else {
        assert!(matches!(result, Err(Error::Tls(_))));
    }
    worker.join().unwrap();
}

#[test]
fn tls_works_without_tokio_and_rejects_wrong_name() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    async_io::block_on(exercise("localhost", true));
    async_io::block_on(exercise("wrong.example", false));
}

#[tokio::test]
async fn tls_works_when_polled_by_tokio() {
    exercise("localhost", true).await;
}

#[test]
fn tls_connection_can_be_reused_without_a_runtime_dependency() {
    let (server_config, client_config) = configs();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, socket);
        for _ in 0..2 {
            let mut header = [0; 2];
            stream.read_exact(&mut header).unwrap();
            let mut body = vec![0; usize::from(u16::from_be_bytes(header))];
            stream.read_exact(&mut body).unwrap();
            let mut answer = Message::decode(&body).unwrap();
            answer.header.qr = true;
            let bytes = answer.encode().unwrap();
            stream
                .write_all(&(bytes.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
            stream.flush().unwrap();
        }
    });
    let tls = TlsStreamProvider::new(
        Arc::new(AsyncIoProvider),
        Arc::new(client_config),
        ServerName::try_from("localhost").unwrap(),
    );
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: addr,
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
        },
        Arc::new(tls),
    )
    .with_idle_pool(1, Duration::from_secs(30));
    let mut question = query();
    assert!(
        async_io::block_on(backend.resolve(&question))
            .unwrap()
            .header
            .qr
    );
    question.header.id += 1;
    assert_eq!(
        async_io::block_on(backend.resolve(&question))
            .unwrap()
            .header
            .id,
        question.header.id
    );
    worker.join().unwrap();
}

#[test]
fn pipelined_tls_reorders_answers_and_preserves_certificate_validation() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    async_io::block_on(async {
        use crate::upstream::{
            PipelinedStreamBackend, PoolConfig, test_runtime::TestRuntime,
        };

        let (server_config, client_config) = configs();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = async_io::Async::new(listener).unwrap();
        let timeout = Duration::from_secs(5);
        let runtime = Arc::new(TestRuntime::default());
        let provider = PipelinedTlsProvider::new(
            TlsStreamProvider::new(
                Arc::new(AsyncIoProvider),
                Arc::new(client_config),
                ServerName::try_from("localhost").unwrap(),
            ),
            addr,
            timeout,
        );
        let backend = PipelinedStreamBackend::new(
            PoolConfig::new().max_connections(1).max_in_flight(2),
            provider,
            timeout,
            timeout,
            "dot",
            &addr.to_string(),
            Arc::clone(&runtime),
        )
        .unwrap();

        let server = async {
            let (socket, _) = bounded(timeout, listener.accept()).await.unwrap();
            let acceptor = futures_rustls::TlsAcceptor::from(Arc::new(server_config));
            let stream = bounded(timeout, acceptor.accept(socket)).await.unwrap();
            let mut stream = TlsStream(stream);
            let mut replies = Vec::new();
            for _ in 0..2 {
                let mut prefix = [0; 2];
                stream.read_exact(&mut prefix, timeout).await.unwrap();
                let mut body = vec![0; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body, timeout).await.unwrap();
                let mut answer = Message::decode(&body).unwrap();
                answer.header.qr = true;
                replies.push(crate::upstream::encode_frame(&answer).unwrap());
            }
            for frame in replies.into_iter().rev() {
                stream.write_all(&frame, timeout).await.unwrap();
            }
            let mut eof = [0; 1];
            let _ = stream.read_exact(&mut eof, timeout).await;
        };
        let client = async {
            let first = query();
            let mut second = query();
            second.header.id = 42;
            second.questions[0].name = Name::from_ascii("other.example").unwrap();
            let (a, b) = async_lattice::join!(backend.resolve(&first), backend.resolve(&second));
            let a = a.unwrap();
            let b = b.unwrap();
            assert_eq!(a.header.id, first.header.id);
            assert_eq!(b.header.id, second.header.id);
            assert_eq!(a.questions, first.questions);
            assert_eq!(b.questions, second.questions);
            assert_eq!(backend.stats().connections_opened(), 1);
            drop(backend);
        };
        runtime.drive(async_lattice::runtime::join::join(server, client)).await;
        runtime.tick(&mut std::task::Context::from_waker(std::task::Waker::noop()));
    });
}

#[test]
fn pipelined_tls_rejects_wrong_server_name() {
    async_io::block_on(async {
        let (server_config, client_config) = configs();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = async_io::Async::new(listener).unwrap();
        let timeout = Duration::from_secs(3);
        let provider = PipelinedTlsProvider::new(
            TlsStreamProvider::new(
                Arc::new(AsyncIoProvider),
                Arc::new(client_config),
                ServerName::try_from("wrong.example").unwrap(),
            ),
            addr,
            timeout,
        );
        let server = async {
            let (socket, _) = bounded(timeout, listener.accept()).await.unwrap();
            let acceptor = futures_rustls::TlsAcceptor::from(Arc::new(server_config));
            let _ = bounded(timeout, acceptor.accept(socket)).await;
        };
        let client = async {
            use crate::upstream::SplitStreamProvider;
            assert!(matches!(provider.open().await, Err(Error::Tls(_))));
        };
        async_lattice::join!(server, client);
    });
}

#[test]
fn pipelined_tls_bounds_unresponsive_raw_provider() {
    struct PendingRaw;

    #[async_trait]
    impl RawStreamProvider for PendingRaw {
        async fn connect(
            &self,
            _: SocketAddr,
            _: Duration,
        ) -> Result<Box<dyn AsyncByteStream>> {
            std::future::pending().await
        }
    }

    let (_, client_config) = configs();
    let provider = PipelinedTlsProvider::new(
        TlsStreamProvider::new(
            Arc::new(PendingRaw),
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        ),
        "127.0.0.1:853".parse().unwrap(),
        Duration::from_millis(10),
    );
    use crate::upstream::SplitStreamProvider;
    assert!(matches!(
        async_io::block_on(provider.open()),
        Err(Error::Timeout)
    ));
}
