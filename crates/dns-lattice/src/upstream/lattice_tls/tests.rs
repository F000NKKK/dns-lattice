use std::time::Duration;

use async_lattice::native::Runtime;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tls_lattice::{
    platform::ServerHandshake,
    rustls::{ClientConfig, RustlsClient, RustlsServer, ServerConfig, pki_types::PrivateKeyDer},
};
use transport_lattice::{
    NativeProvider,
    platform::{TcpBind, TcpListener},
};

use super::*;

fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = cert.der().clone();
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    #[allow(deprecated)]
    let crypto = Arc::new(tls_lattice::rustls::crypto::ring::default_provider());
    let server = ServerConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = tls_lattice::rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

fn query() -> Message {
    Message {
        header: Header {
            id: 21,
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

fn roundtrip(name: &'static str, valid: bool) {
    let mut runtime = Runtime::new().unwrap();
    let clock = Arc::new(runtime.handle());
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(5);
    runtime
        .block_on_until(Instant::now() + timeout, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let backend = TransportTlsBackend::new(
                TcpBackendConfig {
                    server: address,
                    connect_timeout: timeout,
                    read_timeout: timeout,
                },
                provider,
                RustlsClient::new(client_config, name.try_into().unwrap()),
                Arc::clone(&clock),
            );
            let server = async {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let result = RustlsServer::new(server_config)
                    .accept(reader, writer)
                    .await;
                if !valid {
                    assert!(result.is_err());
                    return;
                }
                let mut session = result.unwrap();
                let mut frames = Frames::default();
                let mut answer = Message::decode(frames.next(&mut session).await.unwrap()).unwrap();
                answer.header.qr = true;
                write_frame(&mut session, &answer.encode().unwrap())
                    .await
                    .unwrap();
            };
            let client = async {
                let request = query();
                let result = backend.resolve(&request).await;
                if valid {
                    let answer = result.unwrap();
                    assert_eq!(answer.header.id, request.header.id);
                    assert_eq!(answer.questions, request.questions);
                } else {
                    assert!(matches!(result, Err(Error::Tls(_))));
                }
            };
            async_lattice::join!(server, client);
        })
        .unwrap();
}

#[test]
fn native_dot_validates_server_identity() {
    roundtrip("localhost", true);
    roundtrip("wrong.example", false);
}
