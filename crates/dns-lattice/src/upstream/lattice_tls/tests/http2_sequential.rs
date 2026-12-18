use super::*;
use crate::{
    engine::Resolver,
    server::{NativeDohListenerSettings, RequestHandler, TlsListenerTimeouts},
    upstream::MAX_DNS_MESSAGE,
};
use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::oneshot,
};
use dns_lattice_model::{RData, ResourceRecord, SplitDnsPolicy, UpstreamGroupId};
use http_lattice::{
    http2::{ClientConnection, Config, DEFAULT_MAX_FRAME_SIZE, Event, Frame, Scheme},
    model::{Method, Request, RequestTarget},
};
use tls_lattice::platform::ClientHandshake;
use transport_lattice::platform::{TcpConnection, TcpConnector};

struct Answer;

#[async_trait]
impl UpstreamBackend for Answer {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let mut answer = query.clone();
        answer.header.qr = true;
        answer.answers.push(ResourceRecord {
            name: query.questions[0].name.clone(),
            rtype: RecordType::A,
            class: Class::In,
            ttl: 30,
            rdata: RData::A([192, 0, 2, 19].into()),
        });
        Ok(answer)
    }
}

async fn read_event(
    tls: &mut (impl AsyncRead + AsyncWrite),
    client: &mut ClientConnection,
    buffered: &mut Vec<u8>,
) -> Option<Event> {
    let (frame, remaining) = loop {
        if let Some(parsed) = Frame::parse(buffered, DEFAULT_MAX_FRAME_SIZE).unwrap() {
            break parsed;
        }
        buffered.reserve(4096);
        assert_ne!(
            tls.read_append(buffered)
                .await
                .unwrap_or_else(|error| panic!(
                    "TLS session closed before the HTTP/2 reply: {error}"
                )),
            0,
            "TLS session closed before the HTTP/2 reply"
        );
    };
    let consumed = buffered.len() - remaining.len();
    let effects = client.observe(frame).unwrap();
    buffered.drain(..consumed);
    let mut controls = Vec::new();
    for control in effects.controls {
        control.encode(&mut controls);
    }
    if !controls.is_empty() {
        write_all(tls, &controls).await.unwrap();
        tls.flush().await.unwrap();
    }
    assert!(effects.events.len() <= 1);
    effects.events.into_iter().next()
}

#[test]
fn native_doh_http2_sequential_listener_rejects_trailing_bytes_and_keeps_session() {
    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let (mut server_config, mut client_config) = configs();
    Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    Arc::get_mut(&mut client_config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
    let timeout = Duration::from_secs(3);
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(8), async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = provider.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let handshake = RustlsServer::new(server_config);
            let group = UpstreamGroupId::new("loopback-h2-reuse");
            let policy = SplitDnsPolicy::builder()
                .default_group(group.clone())
                .build();
            let handler = RequestHandler::new(Arc::new(
                Resolver::builder(policy).backend(group, Answer).build(),
            ));
            let config = NativeDohListenerSettings {
                path: "/dns-query".into(),
                max_connections: NonZeroUsize::MIN,
                timeouts: TlsListenerTimeouts {
                    handshake: timeout,
                    io: timeout,
                },
            };
            let (done, stop) = oneshot::channel();
            let serve = handler.serve_transport_doh_http2_sequential_until(
                &listener,
                &handshake,
                &clock,
                &config,
                NonZeroUsize::new(3).unwrap(),
                async {
                    stop.await.unwrap();
                },
            );
            let query_client = async {
                let (rx, tx) = provider
                    .connect(listener.local_addr().unwrap())
                    .await
                    .unwrap()
                    .split();
                let mut tls = RustlsClient::new(client_config, "localhost".try_into().unwrap())
                    .connect(rx, tx)
                    .await
                    .unwrap();
                let (mut h2, preface) =
                    ClientConnection::new("localhost".into(), Scheme::Https, Config::default())
                        .unwrap();
                write_all(&mut tls, &preface).await.unwrap();
                tls.flush().await.unwrap();
                let mut buffered = Vec::new();
                while !h2.ready() {
                    assert!(read_event(&mut tls, &mut h2, &mut buffered).await.is_none());
                }
                for (id, name, trailing) in [
                    (31, "first.example", false),
                    (32, "invalid.example", true),
                    (33, "second.example", false),
                ] {
                    let mut request = query();
                    request.header.id = id;
                    request.questions[0].name = Name::from_ascii(name).unwrap();
                    let mut payload = request.encode().unwrap();
                    if trailing {
                        payload.push(0);
                    }
                    let len = payload.len();
                    let mut req = Request::new(
                        Method::new("POST").unwrap(),
                        RequestTarget::new("/dns-query").unwrap(),
                        payload,
                    );
                    req.headers.insert("host", b"localhost".as_slice()).unwrap();
                    req.headers
                        .insert("content-type", b"application/dns-message".as_slice())
                        .unwrap();
                    let opened = h2.open(req, MAX_DNS_MESSAGE).unwrap();
                    write_all(&mut tls, &opened.headers).await.unwrap();
                    let header = h2.data_header(opened.stream, len as u32).unwrap();
                    write_all(&mut tls, &header.encode()).await.unwrap();
                    write_all(&mut tls, &opened.body).await.unwrap();
                    tls.flush().await.unwrap();
                    loop {
                        if let Some(Event::Response { stream, response }) =
                            read_event(&mut tls, &mut h2, &mut buffered).await
                        {
                            assert_eq!(stream, opened.stream);
                            if trailing {
                                assert_eq!(response.status.as_u16(), 400);
                                assert!(response.body.is_empty());
                                break;
                            }
                            assert_eq!(response.status.as_u16(), 200);
                            let answer = Message::decode(&response.body).unwrap();
                            validate_response(&request, &answer, IdCheck::Match).unwrap();
                            assert_eq!(answer.answers[0].name, request.questions[0].name);
                            assert_eq!(answer.answers[0].rdata, RData::A([192, 0, 2, 19].into()));
                            break;
                        }
                    }
                }
                done.send(()).unwrap();
            };
            let (result, ()) = async_lattice::join!(serve, query_client);
            result.unwrap();
        })
        .unwrap();
    runtime.shutdown();
    assert_eq!(runtime.task_count(), 0);
}
