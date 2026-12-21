use std::{
    future::{Future, pending},
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Instant,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use dns_lattice_model::Message;
use http_lattice::{
    http3::Config,
    http3_wire::{ControlOpening, DATA_FRAME, FrameHeader, FrameRef, HEADERS_FRAME, qpack},
};
use quic_lattice::{
    model::{ApplicationErrorCode, StreamId},
    platform::{Bidirectional, Connection, ReceiveStream, SendStream},
};

use super::*;
use crate::upstream::{HttpBackend, UpstreamBackend};

#[derive(Default)]
struct Observed {
    request: Vec<u8>,
    completed: bool,
    connections: usize,
    close_codes: Vec<ApplicationErrorCode>,
    response_waits: usize,
}

struct Endpoint {
    observed: Arc<Mutex<Observed>>,
    answer: Vec<u8>,
    hold_reply_open: bool,
}

struct Writer(Option<Arc<Mutex<Observed>>>, StreamId);
struct Reader {
    wire: Vec<u8>,
    offset: usize,
    id: StreamId,
    persistent: bool,
    observed: Option<Arc<Mutex<Observed>>>,
}

impl ClientEndpoint for Endpoint {
    type Connection = Self;

    async fn connect(
        &self,
        remote: SocketAddr,
        expected_name: &str,
        _: Instant,
    ) -> io::Result<Self> {
        assert_eq!(remote, "127.0.0.1:443".parse().unwrap());
        assert_eq!(expected_name, "resolver.example");
        self.observed.lock().unwrap().connections += 1;
        Ok(Self {
            observed: Arc::clone(&self.observed),
            answer: self.answer.clone(),
            hold_reply_open: self.hold_reply_open,
        })
    }
}

impl Connection for Endpoint {
    type Send = Writer;
    type Receive = Reader;

    async fn open_bi(&self, _: Instant) -> io::Result<Bidirectional<Writer, Reader>> {
        let id = StreamId::new(0).unwrap();
        Ok((
            Writer(Some(Arc::clone(&self.observed)), id),
            Reader {
                wire: self.answer.clone(),
                offset: 0,
                id,
                persistent: self.hold_reply_open,
                observed: Some(Arc::clone(&self.observed)),
            },
        ))
    }

    async fn accept_bi(&self, _: Instant) -> io::Result<Option<Bidirectional<Writer, Reader>>> {
        panic!("no peer bidirectional stream in this fixture")
    }

    async fn open_uni(&self, _: Instant) -> io::Result<Writer> {
        Ok(Writer(None, StreamId::new(2).unwrap()))
    }

    async fn accept_uni(&self, _: Instant) -> io::Result<Option<Reader>> {
        Ok(Some(Reader {
            wire: ControlOpening::new(None).unwrap().as_bytes().to_vec(),
            offset: 0,
            id: StreamId::new(3).unwrap(),
            persistent: true,
            observed: None,
        }))
    }

    fn close(&self, code: ApplicationErrorCode) -> io::Result<()> {
        self.observed.lock().unwrap().close_codes.push(code);
        Ok(())
    }
}

impl AsyncWrite for Writer {
    async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(observed) = &self.0 {
            observed.lock().unwrap().request.extend_from_slice(data);
        }
        Ok(data.len())
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SendStream for Writer {
    fn id(&self) -> StreamId {
        self.1
    }

    async fn finish(self) -> io::Result<()> {
        self.0.unwrap().lock().unwrap().completed = true;
        Ok(())
    }

    fn reset(self, _: ApplicationErrorCode) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for Reader {
    async fn read_append(&mut self, into: &mut Vec<u8>) -> io::Result<usize> {
        let remaining = &self.wire[self.offset..];
        if remaining.is_empty() && self.persistent {
            if let Some(observed) = &self.observed {
                observed.lock().unwrap().response_waits += 1;
            }
            return pending().await;
        }
        let count = remaining.len().min(into.spare_capacity_mut().len());
        into.extend_from_slice(&remaining[..count]);
        self.offset += count;
        Ok(count)
    }
}

impl ReceiveStream for Reader {
    fn id(&self) -> StreamId {
        self.id
    }

    fn stop(self, _: ApplicationErrorCode) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ImmediateClock;

impl Clock for ImmediateClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    async fn sleep_until(&self, _: Instant) {
        pending().await
    }
}

fn immediate<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly waited"),
    }
}

fn encode_frame(output: &mut Vec<u8>, kind: u64, payload: &[u8]) {
    let head = FrameHeader::encode(kind, payload.len() as u64).unwrap();
    output.extend_from_slice(head.as_bytes());
    output.extend_from_slice(payload);
}

fn query() -> Message {
    Message::decode_exact(&[
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        0, 1, 0, 1,
    ])
    .unwrap()
}

fn fixture(
    query: &Message,
    method: DohMethod,
    media: &[u8],
) -> (HttpBackend, Arc<Mutex<Observed>>) {
    let mut answer = query.clone();
    answer.header.id = 0;
    answer.header.qr = true;
    let answer = answer.encode().unwrap();
    let mut head = Vec::new();
    qpack::encode(
        &mut head,
        &[
            qpack::Field::new(b":status", b"200", false),
            qpack::Field::new(b"content-type", media, false),
        ],
        Config::default().fields,
    )
    .unwrap();
    let mut reply = Vec::new();
    encode_frame(&mut reply, HEADERS_FRAME, &head);
    encode_frame(&mut reply, DATA_FRAME, &answer);
    let observed = Arc::new(Mutex::new(Observed::default()));
    let doh = LatticeDoh3Transport::new(
        Endpoint {
            observed: Arc::clone(&observed),
            answer: reply,
            hold_reply_open: false,
        },
        ImmediateClock,
        "127.0.0.1:443".parse().unwrap(),
        "resolver.example",
        "resolver.example",
        "/dns-query?replace=1",
    )
    .unwrap()
    .with_method(method);
    (
        HttpBackend::new(Arc::new(doh), Duration::from_secs(3)),
        observed,
    )
}

#[test]
fn public_backend_checks_dns_identity_for_http3_get_and_post() {
    let query = query();
    for method in [DohMethod::Get, DohMethod::Post] {
        let (backend, record) = fixture(&query, method, b"application/dns-message");
        let answer = immediate(backend.resolve(&query)).unwrap();
        assert_eq!(answer.header.id, query.header.id);
        assert_eq!(answer.questions, query.questions);
        let record = record.lock().unwrap();
        assert_eq!(record.connections, 1);
        assert!(record.completed);
        let (head, remaining) = FrameRef::parse(&record.request, 1024).unwrap().unwrap();
        let headers = qpack::decode(head.payload(), Config::default().fields).unwrap();
        let get = |name: &[u8]| {
            headers
                .iter()
                .find(|field| field.name.as_ref() == name)
                .unwrap()
                .value
                .as_ref()
        };
        assert_eq!(get(b":authority"), b"resolver.example");
        if method == DohMethod::Post {
            assert_eq!(get(b":method"), b"POST");
            assert_eq!(get(b":path"), b"/dns-query?replace=1");
            assert_eq!(get(b"content-type"), b"application/dns-message");
            let (body, end) = FrameRef::parse(remaining, 1024).unwrap().unwrap();
            assert_eq!(Message::decode_exact(body.payload()).unwrap().header.id, 0);
            assert!(end.is_empty());
        } else {
            assert_eq!(get(b":method"), b"GET");
            assert!(get(b":path").starts_with(b"/dns-query?dns=AA"));
            assert!(remaining.is_empty());
        }
    }
}

#[test]
fn public_backend_rejects_non_dns_media_from_the_http3_provider() {
    let query = query();
    let (backend, _) = fixture(&query, DohMethod::Post, b"text/plain");
    assert!(matches!(
        immediate(backend.resolve(&query)),
        Err(Error::Transport(_))
    ));
}

#[test]
fn public_backend_rejects_a_different_dns_question_over_http3() {
    let query = query();
    let mut other = query.clone();
    other.questions[0].name = dns_lattice_model::Name::from_ascii("other.example").unwrap();
    let (backend, _) = fixture(&other, DohMethod::Get, b"application/dns-message");
    assert!(matches!(
        immediate(backend.resolve(&query)),
        Err(Error::Transport(reason)) if reason.contains("question section")
    ));
}

#[derive(Clone)]
struct ControlledClock(Arc<Mutex<Instant>>);

impl Clock for ControlledClock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }

    async fn sleep_until(&self, deadline: Instant) {
        std::future::poll_fn(|_| {
            if self.now() >= deadline {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

#[test]
fn public_backend_closes_its_pending_http3_exchange_on_timeout_or_drop() {
    // H3_REQUEST_CANCELLED (RFC 9114 §8.1).
    let cancelled = ApplicationErrorCode::new(0x10c).unwrap();
    let query = query();
    for expire in [true, false] {
        let start = Instant::now();
        let clock = ControlledClock(Arc::new(Mutex::new(start)));
        let record = Arc::new(Mutex::new(Observed::default()));
        let transport = LatticeDoh3Transport::new(
            Endpoint {
                observed: Arc::clone(&record),
                answer: Vec::new(),
                hold_reply_open: true,
            },
            clock.clone(),
            "127.0.0.1:443".parse().unwrap(),
            "resolver.example",
            "resolver.example",
            "/dns-query",
        )
        .unwrap();
        let backend = HttpBackend::new(Arc::new(transport), Duration::from_secs(30));
        let mut future = Box::pin(backend.resolve(&query));
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
        {
            let state = record.lock().unwrap();
            assert!(state.completed);
            assert_eq!(state.connections, 1);
            assert_eq!(state.response_waits, 1);
            assert!(state.close_codes.is_empty());
        }
        if expire {
            *clock.0.lock().unwrap() = start + Duration::from_secs(30);
            assert!(matches!(
                future.as_mut().poll(&mut context),
                Poll::Ready(Err(Error::Timeout))
            ));
            // The connection must already be closed when resolve returns.
            assert_eq!(record.lock().unwrap().close_codes, [cancelled]);
        }
        drop(future);
        let state = record.lock().unwrap();
        assert_eq!(state.close_codes, [cancelled]);
        assert_eq!(state.response_waits, 1);
    }
}
