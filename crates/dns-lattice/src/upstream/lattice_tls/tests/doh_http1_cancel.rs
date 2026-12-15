use std::io::ErrorKind;

use async_lattice::{io::write_all, runtime::oneshot};
use futures_util::future::{Either, select};
use http_lattice::http1::{Http1Client, RequestReader, TlsProvider};
use tls_lattice::platform::DuplexTlsSession;

use crate::upstream::{HttpBackend, LatticeDohTransport};

use super::*;

#[test]
fn native_pooled_doh_http1_discards_a_cancelled_exchange_without_replay() {
    check_abandoned_doh(true);
}

#[test]
fn native_pooled_doh_http1_discards_a_timed_out_exchange_without_replay() {
    check_abandoned_doh(false);
}

fn check_abandoned_doh(cancel: bool) {
    let mut runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let provider = NativeProvider::new(handle.reactor().clone());
    let clock = crate::test_runtime::ManualExecutor::new(handle);
    let (server_config, client_config) = configs();
    let timeout = Duration::from_secs(2);

    crate::test_runtime::drive(&mut runtime, async {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let http = Http1Client::new(
            TlsProvider::new(
                provider,
                listener.local_addr().unwrap(),
                RustlsClient::new(client_config, "localhost".try_into().unwrap()),
            ),
            clock.clone(),
        )
        .with_pool(
            "localhost",
            NonZeroUsize::MIN,
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        let backend = HttpBackend::new(
            Arc::new(LatticeDohTransport::new(http, "localhost", "/dns-query").unwrap()),
            timeout,
        );
        let first = query();
        let mut next = first.clone();
        next.header.id += 1;
        next.questions[0].name = Name::from_ascii("fresh.example").unwrap();
        let (seen_request, received) = oneshot::channel();

        let peer = async {
            let tls = RustlsServer::new(server_config);
            {
                let (reader, writer) = listener.accept().await.unwrap().split();
                let mut requests = RequestReader::new(tls.accept(reader, writer).await.unwrap());
                let request = requests.read(1024).await.unwrap().unwrap();
                assert_eq!(
                    Message::decode(&request.request.body).unwrap().questions,
                    first.questions
                );
                if cancel {
                    seen_request.send(()).unwrap();
                } else {
                    clock.advance(timeout);
                }
                // Refuse to close the peer first, and verify that the request
                // isn't replayed on this connection before the client closes it.
                match requests.read(1024).await {
                    Ok(None) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::UnexpectedEof
                                | ErrorKind::ConnectionReset
                                | ErrorKind::ConnectionAborted
                        ) => {}
                    other => panic!("expected client closure without replay: {other:?}"),
                }
            }

            let (reader, writer) = listener.accept().await.unwrap().split();
            let (rx, mut tx, driver) = tls
                .accept(reader, writer)
                .await
                .unwrap()
                .into_duplex()
                .unwrap();
            let next_questions = &next.questions;
            let reply = async move {
                let mut requests = RequestReader::new(rx);
                let pending = requests.read(1024).await.unwrap().unwrap();
                let mut answer = Message::decode(&pending.request.body).unwrap();
                assert_eq!(
                    &answer.questions, next_questions,
                    "only new calls reach the new socket"
                );
                assert_eq!(answer.header.id, 0);
                answer.header.qr = true;
                let response = answer.encode().unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    response.len()
                );
                write_all(&mut tx, head.as_bytes()).await.unwrap();
                write_all(&mut tx, &response).await.unwrap();
                async_lattice::io::AsyncWrite::flush(&mut tx).await.unwrap();
            };
            let ((), _) = async_lattice::join!(reply, driver);
        };
        let request = async {
            let start = clock.now();
            if cancel {
                match select(backend.resolve(&first), received).await {
                    Either::Right((Ok(()), pending_request)) => drop(pending_request),
                    _ => panic!("the DoH request should still be waiting for its response"),
                }
                assert_eq!(clock.now(), start);
            } else {
                assert_eq!(backend.resolve(&first).await.unwrap_err(), Error::Timeout);
                assert_eq!(clock.now() - start, timeout);
            }
            let mut expected = next.clone();
            expected.header.qr = true;
            assert_eq!(backend.resolve(&next).await.unwrap(), expected);
        };
        async_lattice::join!(peer, request);
    });
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
