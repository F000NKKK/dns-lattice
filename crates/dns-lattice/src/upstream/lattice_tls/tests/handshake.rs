use async_lattice::io::AsyncRead;

use super::*;

#[test]
fn native_dot_reports_transport_when_loopback_peer_closes_before_tls() {
    check_handshake_failure(false);
}

#[test]
fn native_dot_reports_tls_when_loopback_certificate_is_untrusted() {
    check_handshake_failure(true);
}

fn check_handshake_failure(untrusted: bool) {
    for pipelined in [false, true] {
        let mut runtime = Runtime::new().unwrap();
        let clock = Arc::new(runtime.handle());
        let (server_config, trusted) = configs();
        // Both independently created certificates name localhost. The
        // untrusted case only differs by its trust store, not its SNI.
        let client_config = if untrusted { configs().1 } else { trusted };
        let timeout = Duration::from_secs(5);
        runtime
            .block_on_until(Instant::now() + timeout, async {
                let provider = NativeProvider::new(clock.reactor().clone());
                let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let config = TcpBackendConfig {
                    server: listener.local_addr().unwrap(),
                    connect_timeout: timeout,
                    read_timeout: timeout,
                };
                let handshake = RustlsClient::new(client_config, "localhost".try_into().unwrap());
                let peer = async {
                    let (mut reader, writer) = listener.accept().await.unwrap().split();
                    if untrusted {
                        assert!(
                            RustlsServer::new(server_config)
                                .accept(reader, writer)
                                .await
                                .is_err()
                        );
                    } else {
                        // Observe the client's first write before closing,
                        // isolating this failure from the TCP connect itself.
                        let mut hello = Vec::with_capacity(4096);
                        assert_ne!(reader.read_append(&mut hello).await.unwrap(), 0);
                    }
                };
                let client = async {
                    if pipelined {
                        TransportPipelinedTlsProvider::new(config, provider, handshake, clock)
                            .open()
                            .await
                            .map(|_| ())
                    } else {
                        TransportTlsBackend::new(config, provider, handshake, clock)
                            .resolve(&query())
                            .await
                            .map(|_| ())
                    }
                };
                let ((), result) = async_lattice::join!(peer, client);
                if untrusted {
                    assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
                } else {
                    assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
                }
            })
            .unwrap();
    }
}
