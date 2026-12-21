use std::{
    collections::VecDeque,
    future::pending,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Instant,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use async_trait::async_trait;
use dns_lattice_async::wire::encode_frame_with_id;
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, RData, RecordType, ResourceRecord,
    SplitDnsPolicy, UpstreamGroupId,
};
use futures_util::FutureExt;
use quic_lattice::{
    model::{ApplicationErrorCode, StreamId},
    platform::Bidirectional,
};

use super::*;
use crate::{engine::Resolver, upstream::UpstreamBackend};

const BUDGET: Duration = Duration::from_secs(2);

struct TestClock(Mutex<Instant>);

impl TestClock {
    fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }

    async fn sleep_until(&self, end: Instant) {
        std::future::poll_fn(|_| {
            if self.now() >= end {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

#[derive(Default)]
struct Log {
    sent: Vec<(u64, Vec<u8>)>,
    reset: Vec<(u64, u64)>,
    stop: Vec<(u64, u64)>,
    close: Vec<u64>,
    reads: usize,
    writes: usize,
    interrupt_at_read: VecDeque<usize>,
    expire_at_next_read: Option<(Arc<TestClock>, Instant)>,
    expire_at_next_write: Option<(Arc<TestClock>, Instant)>,
    expire_at_request_eof: Option<(Arc<TestClock>, Instant)>,
}

type Journal = Arc<Mutex<Log>>;

struct WriteHalf {
    id: StreamId,
    journal: Journal,
    bytes: Vec<u8>,
    expire_at_finish: Option<(Arc<TestClock>, Instant)>,
}

struct ReadHalf {
    id: StreamId,
    journal: Journal,
    bytes: VecDeque<u8>,
    fin: bool,
}

impl AsyncWrite for WriteHalf {
    async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut log = self.journal.lock().unwrap();
        log.writes += 1;
        if let Some((clock, deadline)) = log.expire_at_next_write.take() {
            *clock.0.lock().unwrap() = deadline;
        }
        let n = 3.min(data.len());
        self.bytes.extend_from_slice(&data[..n]);
        Ok(n)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SendStream for WriteHalf {
    fn id(&self) -> StreamId {
        self.id
    }

    async fn finish(self) -> io::Result<()> {
        if let Some((clock, deadline)) = self.expire_at_finish {
            *clock.0.lock().unwrap() = deadline;
        }
        self.journal
            .lock()
            .unwrap()
            .sent
            .push((self.id.get(), self.bytes));
        Ok(())
    }

    fn reset(self, code: ApplicationErrorCode) -> io::Result<()> {
        self.journal
            .lock()
            .unwrap()
            .reset
            .push((self.id.get(), code.get()));
        Ok(())
    }
}

impl AsyncRead for ReadHalf {
    async fn read_append(&mut self, dest: &mut Vec<u8>) -> io::Result<usize> {
        {
            let mut log = self.journal.lock().unwrap();
            log.reads += 1;
            if let Some((clock, deadline)) = log.expire_at_next_read.take() {
                *clock.0.lock().unwrap() = deadline;
            }
            if log.interrupt_at_read.front() == Some(&log.reads) {
                log.interrupt_at_read.pop_front();
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        let n = (dest.capacity() - dest.len()).min(1).min(self.bytes.len());
        if n == 0 {
            if !self.fin {
                return pending().await;
            }
            if let Some((clock, deadline)) =
                self.journal.lock().unwrap().expire_at_request_eof.take()
            {
                *clock.0.lock().unwrap() = deadline;
            }
        }
        dest.extend(self.bytes.drain(..n));
        Ok(n)
    }
}

impl ReceiveStream for ReadHalf {
    fn id(&self) -> StreamId {
        self.id
    }

    fn stop(self, code: ApplicationErrorCode) -> io::Result<()> {
        self.journal
            .lock()
            .unwrap()
            .stop
            .push((self.id.get(), code.get()));
        Ok(())
    }
}

#[derive(Default)]
struct AdmissionGate {
    opened: AtomicBool,
    attempts: Mutex<Vec<Instant>>,
}

struct TestConnection {
    streams: Mutex<VecDeque<(Vec<u8>, bool)>>,
    ids: AtomicUsize,
    journal: Journal,
    expire_at_accept: Option<Arc<TestClock>>,
    expire_at_next_finish: Mutex<Option<Arc<TestClock>>>,
    wait_for_second: Option<AdmissionGate>,
}

impl TestConnection {
    fn new(streams: impl IntoIterator<Item = (Vec<u8>, bool)>) -> Self {
        Self {
            streams: Mutex::new(streams.into_iter().collect()),
            ids: AtomicUsize::new(0),
            journal: Journal::default(),
            expire_at_accept: None,
            expire_at_next_finish: Mutex::new(None),
            wait_for_second: None,
        }
    }
}

impl Connection for TestConnection {
    type Send = WriteHalf;
    type Receive = ReadHalf;

    async fn open_bi(&self, _: Instant) -> io::Result<Bidirectional<WriteHalf, ReadHalf>> {
        unreachable!()
    }

    async fn accept_bi(
        &self,
        deadline: Instant,
    ) -> io::Result<Option<Bidirectional<WriteHalf, ReadHalf>>> {
        if self.ids.load(Ordering::SeqCst) == 1
            && let Some(gate) = &self.wait_for_second
        {
            gate.attempts.lock().unwrap().push(deadline);
            std::future::poll_fn(|_| {
                if gate.opened.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }
        if let Some(clock) = &self.expire_at_accept {
            *clock.0.lock().unwrap() = deadline;
        }
        let Some((bytes, fin)) = self.streams.lock().unwrap().pop_front() else {
            return Ok(None);
        };
        let id = StreamId::new(4 * self.ids.fetch_add(1, Ordering::SeqCst) as u64).unwrap();
        Ok(Some((
            WriteHalf {
                id,
                journal: Arc::clone(&self.journal),
                bytes: Vec::new(),
                expire_at_finish: self
                    .expire_at_next_finish
                    .lock()
                    .unwrap()
                    .take()
                    .map(|clock| (clock, deadline)),
            },
            ReadHalf {
                id,
                journal: Arc::clone(&self.journal),
                bytes: bytes.into(),
                fin,
            },
        )))
    }

    async fn open_uni(&self, _: Instant) -> io::Result<WriteHalf> {
        unreachable!()
    }

    async fn accept_uni(&self, _: Instant) -> io::Result<Option<ReadHalf>> {
        unreachable!()
    }

    fn close(&self, code: ApplicationErrorCode) -> io::Result<()> {
        self.journal.lock().unwrap().close.push(code.get());
        Ok(())
    }
}

struct Counter(Arc<AtomicUsize>);

#[async_trait]
impl UpstreamBackend for Counter {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut reply = query.clone();
        reply.header.qr = true;
        if let Some(question) = query.questions.first()
            && question.qtype == RecordType::Txt
        {
            reply.answers.push(ResourceRecord {
                name: question.name.clone(),
                rtype: RecordType::Txt,
                class: Class::In,
                ttl: 60,
                rdata: RData::Txt(vec![vec![b'a'; 240], vec![b'b'; 240]]),
            });
        }
        Ok(reply)
    }
}

fn handler() -> (RequestHandler, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let group = UpstreamGroupId::new("loopback");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    (
        RequestHandler::new(Arc::new(
            Resolver::builder(policy)
                .backend(group, Counter(Arc::clone(&calls)))
                .build(),
        )),
        calls,
    )
}

fn query(name: &str) -> Message {
    Message {
        header: Header {
            id: 0,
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

fn serve(handler: &RequestHandler, conn: &TestConnection) -> Result<bool> {
    handler
        .serve_lattice_doq_exchange(conn, &TestClock::new(), BUDGET)
        .now_or_never()
        .unwrap()
}

fn decode(frame: &[u8]) -> Message {
    assert_eq!(
        u16::from_be_bytes(frame[..2].try_into().unwrap()) as usize,
        frame.len() - 2
    );
    Message::decode_exact(&frame[2..]).unwrap()
}

#[test]
fn two_fragmented_exchanges_reuse_connection_and_close_neither_stream_early() {
    let (handler, calls) = handler();
    let first = query("first.example");
    let second = query("second.example");
    let conn = TestConnection::new([
        (encode_frame_with_id(&first, 0).unwrap(), true),
        (encode_frame_with_id(&second, 0).unwrap(), true),
    ]);
    assert_eq!(serve(&handler, &conn), Ok(true));
    assert_eq!(serve(&handler, &conn), Ok(true));
    assert_eq!(serve(&handler, &conn), Ok(false));
    let log = conn.journal.lock().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(log.sent.len(), 2);
    for ((id, reply), request) in log.sent.iter().zip([first, second]) {
        assert_eq!(*id % 4, 0);
        let reply = decode(reply);
        assert!(reply.header.qr);
        assert_eq!(reply.header.id, 0);
        assert_eq!(reply.questions, request.questions);
    }
    assert!(log.close.is_empty() && log.reset.is_empty() && log.stop.is_empty());
}

#[test]
fn interrupted_reads_keep_the_partial_query_and_fin() {
    let (handler, calls) = handler();
    let request = query("interrupted.example");
    let frame = encode_frame_with_id(&request, 0).unwrap();
    let reads = frame.len() + 1;
    let conn = TestConnection::new([(frame, true)]);
    conn.journal.lock().unwrap().interrupt_at_read = [2, 8, reads + 2].into();
    assert_eq!(serve(&handler, &conn), Ok(true));
    let log = conn.journal.lock().unwrap();
    assert_eq!(log.reads, reads + 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(decode(&log.sent[0].1).questions, request.questions);
    assert!(log.close.is_empty() && log.reset.is_empty() && log.stop.is_empty());
}

#[test]
fn continually_interrupted_reads_yield_and_leave_the_connection_open_at_timeout() {
    let (handler, calls) = handler();
    let frame = encode_frame_with_id(&query("interrupted.example"), 0).unwrap();
    let conn = TestConnection::new([(frame, true)]);
    conn.journal.lock().unwrap().interrupt_at_read = (1..=128).collect();
    let clock = TestClock::new();
    let end = clock.now() + BUDGET;
    let mut exchange = std::pin::pin!(handler.serve_lattice_doq_exchange(&conn, &clock, BUDGET));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(exchange.as_mut().poll(&mut cx).is_pending());
    assert_eq!(conn.journal.lock().unwrap().reads, 64);
    *clock.0.lock().unwrap() = end;
    assert_eq!(
        exchange.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Timeout))
    );
    let log = conn.journal.lock().unwrap();
    assert_eq!(log.reads, 64);
    assert_eq!(log.stop, [(0, 3)]);
    assert_eq!(log.reset, [(0, 3)]);
    assert!(log.close.is_empty() && log.sent.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn deadline_reached_during_accept_does_not_read_the_query() {
    let (handler, calls) = handler();
    let request = query("late.example");
    let ready = encode_frame_with_id(&request, 0).unwrap();
    let mut conn = TestConnection::new([(ready, true)]);
    let clock = Arc::new(TestClock::new());
    conn.expire_at_accept = Some(Arc::clone(&clock));
    assert_eq!(
        handler
            .serve_lattice_doq_exchange(&conn, clock.as_ref(), BUDGET)
            .now_or_never(),
        Some(Err(Error::Timeout)),
    );
    let log = conn.journal.lock().unwrap();
    assert_eq!(conn.ids.load(Ordering::SeqCst), 1);
    assert_eq!(log.reads, 0);
    assert_eq!(log.reset, [(0, 3)]);
    assert_eq!(log.stop, [(0, 3)]);
    assert!(log.close.is_empty() && log.sent.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn finishing_at_the_deadline_reports_timeout_but_leaves_the_connection_usable() {
    let (handler, calls) = handler();
    let first = query("finish-late.example");
    let second = query("finish-in-time.example");
    let conn = TestConnection::new([
        (encode_frame_with_id(&first, 0).unwrap(), true),
        (encode_frame_with_id(&second, 0).unwrap(), true),
    ]);
    let clock = Arc::new(TestClock::new());
    *conn.expire_at_next_finish.lock().unwrap() = Some(Arc::clone(&clock));
    let exchange = || {
        handler
            .serve_lattice_doq_exchange(&conn, clock.as_ref(), BUDGET)
            .now_or_never()
            .unwrap()
    };
    assert_eq!(exchange(), Err(Error::Timeout));
    assert_eq!(exchange(), Ok(true));
    let log = conn.journal.lock().unwrap();
    // finish already consumed the first send half: the reply may have reached
    // the peer and cannot be retracted, even though its local budget expired.
    assert_eq!(log.sent.len(), 2);
    assert_eq!(log.sent[0].0, 0);
    assert_eq!(log.sent[1].0, 4);
    assert_eq!(decode(&log.sent[0].1).questions, first.questions);
    assert_eq!(decode(&log.sent[1].1).questions, second.questions);
    assert!(log.close.is_empty() && log.reset.is_empty() && log.stop.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn late_fin_does_not_deliver_a_frame_to_the_dns_decoder() {
    let wire = encode_frame_with_id(&query("late.example"), 0).unwrap();
    let clock = Arc::new(TestClock::new());
    let deadline = clock.now() + BUDGET;
    for length in [wire.len() - 1, wire.len()] {
        let journal = Arc::new(Mutex::new(Log {
            expire_at_request_eof: Some((Arc::clone(&clock), deadline)),
            ..Log::default()
        }));
        let mut read = ReadHalf {
            id: StreamId::new(0).unwrap(),
            journal,
            bytes: wire[..length].iter().copied().collect(),
            fin: true,
        };
        *clock.0.lock().unwrap() = deadline - BUDGET;
        let mut frame = Vec::new();
        assert_eq!(
            receive_message(&mut read, &mut frame, clock.as_ref(), deadline).now_or_never(),
            Some(Err((REQUEST_CANCELLED, Error::Timeout))),
        );
        assert_eq!(frame, wire[..length]);
    }
}

#[test]
fn incomplete_request_fin_at_deadline_preserves_the_connection() {
    let (handler, calls) = handler();
    let mut incomplete = encode_frame_with_id(&query("late.example"), 0).unwrap();
    incomplete.pop();
    let next = query("next.example");
    let conn = TestConnection::new([
        (incomplete, true),
        (encode_frame_with_id(&next, 0).unwrap(), true),
    ]);
    let clock = Arc::new(TestClock::new());
    let deadline = clock.now() + BUDGET;
    conn.journal.lock().unwrap().expire_at_request_eof = Some((Arc::clone(&clock), deadline));
    let exchange = || {
        handler
            .serve_lattice_doq_exchange(&conn, clock.as_ref(), BUDGET)
            .now_or_never()
            .unwrap()
    };
    assert_eq!(exchange(), Err(Error::Timeout));
    {
        let log = conn.journal.lock().unwrap();
        assert!(log.close.is_empty());
        assert_eq!(log.reset, [(0, 3)]);
        assert_eq!(log.stop, [(0, 3)]);
        assert!(log.sent.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    assert_eq!(exchange(), Ok(true));
    let log = conn.journal.lock().unwrap();
    assert!(log.close.is_empty());
    assert_eq!(log.sent.len(), 1);
    assert_eq!(log.sent[0].0, 4);
    assert_eq!(decode(&log.sent[0].1).questions, next.questions);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn zero_budget_does_not_accept_a_waiting_stream() {
    let (handler, calls) = handler();
    let ready = encode_frame_with_id(&query("ready.example"), 0).unwrap();
    let conn = TestConnection::new([(ready, true)]);
    assert_eq!(
        handler
            .serve_lattice_doq_exchange(&conn, &TestClock::new(), Duration::ZERO)
            .now_or_never(),
        Some(Err(Error::Timeout)),
    );
    assert_eq!(conn.ids.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(serve(&handler, &conn), Ok(true));
}

#[test]
fn incomplete_exchange_can_time_out_without_blocking_a_second_stream() {
    let (handler, calls) = handler();
    let request = query("query.example");
    let wire = encode_frame_with_id(&request, 0).unwrap();
    let conn = TestConnection::new([(wire.clone(), false), (wire, true)]);
    let clock = TestClock::new();
    let mut stalled = std::pin::pin!(handler.serve_lattice_doq_exchange(&conn, &clock, BUDGET));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stalled.as_mut().poll(&mut cx).is_pending());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(serve(&handler, &conn), Ok(true));
    *clock.0.lock().unwrap() += BUDGET;
    assert_eq!(
        stalled.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Timeout))
    );
    let log = conn.journal.lock().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(log.sent[0].0, 4);
    assert_eq!(log.reset, [(0, 3)]);
    assert_eq!(log.stop, [(0, 3)]);
    assert!(log.close.is_empty());
}

#[test]
fn dropping_a_server_exchange_cancels_only_its_pending_resolution() {
    struct PendingResolution {
        calls: Counter,
        dropped: Arc<AtomicUsize>,
        blocked_name: Name,
    }

    struct ResolutionDrop<'a>(&'a AtomicUsize);

    impl Drop for ResolutionDrop<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl UpstreamBackend for PendingResolution {
        async fn resolve(&self, query: &Message) -> Result<Message> {
            if query.questions[0].name == self.blocked_name {
                self.calls.0.fetch_add(1, Ordering::SeqCst);
                let _guard = ResolutionDrop(&self.dropped);
                pending().await
            } else {
                self.calls.resolve(query).await
            }
        }
    }

    let first = query("pending.example");
    let second = query("concurrent.example");
    let third = query("next.example");
    let calls = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let group = UpstreamGroupId::new("cancelled-server-exchange");
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(group.clone())
            .build(),
    )
    .backend(
        group,
        PendingResolution {
            calls: Counter(Arc::clone(&calls)),
            dropped: Arc::clone(&dropped),
            blocked_name: first.questions[0].name.clone(),
        },
    )
    .build();

    let handler = RequestHandler::new(Arc::new(resolver));
    let conn = TestConnection::new(
        [&first, &second, &third].map(|message| (encode_frame_with_id(message, 0).unwrap(), true)),
    );
    let clock = TestClock::new();
    let mut stalled = Box::pin(handler.serve_lattice_doq_exchange(&conn, &clock, BUDGET));
    assert!(
        stalled
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(serve(&handler, &conn), Ok(true));
    assert_eq!(dropped.load(Ordering::SeqCst), 0);

    drop(stalled);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(serve(&handler, &conn), Ok(true));
    assert_eq!(serve(&handler, &conn), Ok(false));

    let log = conn.journal.lock().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        log.sent
            .iter()
            .map(|(id, reply)| (*id, decode(reply).questions))
            .collect::<Vec<_>>(),
        [(4, second.questions), (8, third.questions)],
    );
    assert_eq!(log.reset, [(0, REQUEST_CANCELLED.get())]);
    assert!(log.stop.is_empty() && log.close.is_empty());
}

#[test]
fn ready_short_read_at_deadline_stops_before_reading_more() {
    let (handler, calls) = handler();
    let request = query("request.example");
    let wire = encode_frame_with_id(&request, 0).unwrap();
    let conn = TestConnection::new([(wire.clone(), true), (wire, true)]);
    let clock = Arc::new(TestClock::new());
    conn.journal.lock().unwrap().expire_at_next_read =
        Some((Arc::clone(&clock), clock.now() + BUDGET));

    assert_eq!(
        handler
            .serve_lattice_doq_exchange(&conn, clock.as_ref(), BUDGET)
            .now_or_never(),
        Some(Err(Error::Timeout)),
    );
    {
        let log = conn.journal.lock().unwrap();
        assert_eq!(log.reads, 1, "no further read may start at the deadline");
        assert_eq!(log.reset, [(0, REQUEST_CANCELLED.get())]);
        assert_eq!(log.stop, [(0, REQUEST_CANCELLED.get())]);
        assert!(log.sent.is_empty() && log.close.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    assert_eq!(serve(&handler, &conn), Ok(true));
    let log = conn.journal.lock().unwrap();
    assert_eq!(log.sent.len(), 1);
    assert_eq!(log.sent[0].0, 4);
    assert_eq!(decode(&log.sent[0].1).questions, request.questions);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn ready_short_write_at_deadline_stops_before_writing_more() {
    let (handler, calls) = handler();
    let request = query("query.example");
    let next = query("next.example");
    let conn = TestConnection::new([
        (encode_frame_with_id(&request, 0).unwrap(), true),
        (encode_frame_with_id(&next, 0).unwrap(), true),
    ]);
    let clock = Arc::new(TestClock::new());
    conn.journal.lock().unwrap().expire_at_next_write =
        Some((Arc::clone(&clock), clock.now() + BUDGET));

    assert_eq!(
        handler
            .serve_lattice_doq_exchange(&conn, clock.as_ref(), BUDGET)
            .now_or_never(),
        Some(Err(Error::Timeout)),
    );
    {
        let log = conn.journal.lock().unwrap();
        assert_eq!(log.writes, 1, "no I/O call may start after the deadline");
        assert_eq!(log.reset, [(0, REQUEST_CANCELLED.get())]);
        assert!(log.sent.is_empty() && log.stop.is_empty() && log.close.is_empty());
    }

    assert_eq!(serve(&handler, &conn), Ok(true));
    let log = conn.journal.lock().unwrap();
    assert_eq!(log.sent.len(), 1);
    assert_eq!(log.sent[0].0, 4);
    assert_eq!(decode(&log.sent[0].1).questions, next.questions);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn timing_out_a_partially_written_reply_does_not_close_the_connection() {
    let (handler, calls) = handler();
    let mut large = query("large.example");
    large.questions[0].qtype = RecordType::Txt;
    let next = query("small.example");
    let conn = TestConnection::new([
        (encode_frame_with_id(&large, 0).unwrap(), true),
        (encode_frame_with_id(&next, 0).unwrap(), true),
    ]);
    let clock = TestClock::new();
    let mut exchange = std::pin::pin!(handler.serve_lattice_doq_exchange(&conn, &clock, BUDGET));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(exchange.as_mut().poll(&mut cx).is_pending());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(conn.journal.lock().unwrap().sent.is_empty());
    assert_eq!(serve(&handler, &conn), Ok(true));
    *clock.0.lock().unwrap() += BUDGET;
    assert_eq!(
        exchange.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Timeout))
    );
    let log = conn.journal.lock().unwrap();
    assert_eq!(log.sent.len(), 1);
    assert_eq!(log.sent[0].0, 4);
    assert_eq!(decode(&log.sent[0].1).questions, next.questions);
    assert_eq!(log.reset, [(0, 3)]);
    assert!(log.stop.is_empty() && log.close.is_empty());
}

#[test]
fn malformed_messages_close_connection_before_resolving() {
    let (handler, calls) = handler();
    let request = query("query.example");
    let wire = encode_frame_with_id(&request, 0).unwrap();
    let mut response = request.clone();
    response.header.qr = true;
    for bad in [
        encode_frame_with_id(&request, 1).unwrap(),
        encode_frame_with_id(&response, 0).unwrap(),
        wire[..wire.len() - 1].to_vec(),
        [wire.as_slice(), wire.as_slice()].concat(),
    ] {
        let conn = TestConnection::new([(bad, true)]);
        assert!(matches!(serve(&handler, &conn), Err(Error::Transport(_))));
        let log = conn.journal.lock().unwrap();
        assert_eq!(log.close, [2]);
        assert!(log.sent.is_empty());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn zone_transfer_returns_not_implemented_without_calling_resolver() {
    let (handler, calls) = handler();
    let mut request = query("query.example");
    request.questions[0].qtype = RecordType::Other(252);
    let conn = TestConnection::new([(encode_frame_with_id(&request, 0).unwrap(), true)]);
    assert_eq!(serve(&handler, &conn), Ok(true));
    let log = conn.journal.lock().unwrap();
    let reply = decode(&log.sent[0].1);
    assert_eq!(reply.header.rcode, Rcode::NotImp);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(log.close.is_empty());
}

#[test]
fn ready_fragmented_exchange_yields_before_consuming_all_input() {
    use dns_lattice_model::{Edns, EdnsOption};

    let (handler, calls) = handler();
    let mut request = query("fragmented.example");
    let mut edns = Edns::new(1232);
    edns.push_option(EdnsOption::new(12, vec![0; 320]).unwrap());
    request.set_edns(Some(edns));
    let conn = TestConnection::new([(encode_frame_with_id(&request, 0).unwrap(), true)]);
    let clock = TestClock::new();
    let mut exchange = std::pin::pin!(handler.serve_lattice_doq_exchange(&conn, &clock, BUDGET));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(exchange.as_mut().poll(&mut cx).is_pending());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for _ in 0..10 {
        if let Poll::Ready(result) = exchange.as_mut().poll(&mut cx) {
            assert_eq!(result, Ok(true));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let log = conn.journal.lock().unwrap();
            assert_eq!(log.sent.len(), 1);
            assert_eq!(decode(&log.sent[0].1).questions, request.questions);
            return;
        }
    }
    panic!("fragmented exchange did not resume");
}

#[test]
fn rejects_a_nonzero_request_id_without_waiting_for_the_payload_or_fin() {
    let (handler, calls) = handler();
    let mut request = encode_frame_with_id(&query("wrong-id.example"), 0x1234).unwrap();
    request.truncate(4);
    let conn = TestConnection::new([(request, false)]);
    assert!(matches!(
        handler
            .serve_lattice_doq_exchange(&conn, &TestClock::new(), BUDGET)
            .now_or_never(),
        Some(Err(Error::Transport(message))) if message == "DoQ message ID is not zero"
    ));
    let log = conn.journal.lock().unwrap();
    assert_eq!(log.reads, 4);
    assert_eq!(log.stop, [(0, 2)]);
    assert_eq!(log.reset, [(0, 2)]);
    assert_eq!(log.close, [2]);
    assert!(log.sent.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn session_obeys_stream_limit_and_keeps_serving_after_a_local_timeout() {
    crate::test_runtime::run_with(|runtime| async move {
        for limit in [1, 2] {
            let (handler, calls) = handler();
            let first = encode_frame_with_id(&query("stalled.example"), 0).unwrap();
            let next = query("after-stall.example");
            let second = encode_frame_with_id(&next, 0).unwrap();
            let conn = TestConnection::new([(first, false), (second, true)]);
            let clock = crate::test_runtime::ManualExecutor::new(runtime.clone());
            let errors = Mutex::new(Vec::new());
            let mut session = pin!(handler.serve_lattice_doq_session(
                &conn,
                &clock,
                NonZeroUsize::new(limit).unwrap(),
                BUDGET,
                |error| errors.lock().unwrap().push(error),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..64 {
                assert!(session.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(conn.ids.load(Ordering::SeqCst), limit);
            {
                let log = conn.journal.lock().unwrap();
                assert_eq!(log.sent.len(), limit - 1);
                assert!(log.reset.is_empty() && log.close.is_empty());
            }
            assert!(errors.lock().unwrap().is_empty());
            clock.advance(BUDGET);
            assert_eq!(session.await, Ok(()));

            assert_eq!(&*errors.lock().unwrap(), &[Error::Timeout]);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let log = conn.journal.lock().unwrap();
            assert_eq!(log.sent.len(), 1);
            assert_eq!(log.sent[0].0, 4);
            assert_eq!(decode(&log.sent[0].1).questions, next.questions);
            assert_eq!(log.reset, [(0, REQUEST_CANCELLED.get())]);
            assert_eq!(log.stop, [(0, REQUEST_CANCELLED.get())]);
            assert!(log.close.is_empty());
        }
    });
}

#[test]
fn completing_an_exchange_preserves_the_pending_admission_and_its_deadline() {
    use dns_lattice_model::{Edns, EdnsOption};

    for expire in [true, false] {
        let (handler, calls) = handler();
        let mut first = query("fragmented.example");
        let mut edns = Edns::new(1232);
        edns.push_option(EdnsOption::new(12, vec![0; 320]).unwrap());
        first.set_edns(Some(edns));
        let next = query("next.example");
        let mut conn = TestConnection::new(
            [&first, &next].map(|message| (encode_frame_with_id(message, 0).unwrap(), true)),
        );
        conn.wait_for_second = Some(AdmissionGate::default());
        let gate = conn.wait_for_second.as_ref().unwrap();
        let clock = TestClock::new();
        let started = clock.now();
        let deadline = started + BUDGET;
        let mut session = pin!(handler.serve_lattice_doq_session(
            &conn,
            &clock,
            NonZeroUsize::new(2).unwrap(),
            BUDGET,
            |error| panic!("the admitted exchange failed: {error}"),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(session.as_mut().poll(&mut cx).is_pending());
        assert_eq!(*gate.attempts.lock().unwrap(), [deadline]);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        *clock.0.lock().unwrap() = started + BUDGET / 2;
        for _ in 0..32 {
            assert!(session.as_mut().poll(&mut cx).is_pending());
            if !conn.journal.lock().unwrap().sent.is_empty() {
                break;
            }
        }
        assert_eq!(conn.journal.lock().unwrap().sent.len(), 1);
        assert_eq!(*gate.attempts.lock().unwrap(), [deadline]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        if expire {
            *clock.0.lock().unwrap() = deadline;
            assert_eq!(
                session.as_mut().poll(&mut cx),
                Poll::Ready(Err(Error::Timeout))
            );
            assert_eq!(conn.ids.load(Ordering::SeqCst), 1);
        } else {
            gate.opened.store(true, Ordering::SeqCst);
            let mut ended = false;
            for _ in 0..32 {
                if let Poll::Ready(result) = session.as_mut().poll(&mut cx) {
                    assert_eq!(result, Ok(()));
                    ended = true;
                    break;
                }
            }
            assert!(ended);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                decode(&conn.journal.lock().unwrap().sent[1].1).questions,
                next.questions
            );
        }
        assert_eq!(*gate.attempts.lock().unwrap(), [deadline]);
        let log = conn.journal.lock().unwrap();
        assert!(log.reset.is_empty() && log.close.is_empty());
    }
}

#[test]
fn a_session_protocol_error_cancels_the_other_admitted_streams() {
    let (handler, calls) = handler();
    let partial = encode_frame_with_id(&query("incomplete.example"), 0).unwrap();
    let mut response = query("not-a-query.example");
    response.header.qr = true;
    let invalid = encode_frame_with_id(&response, 0).unwrap();
    let conn = TestConnection::new([(partial, false), (invalid, true)]);
    let clock = TestClock::new();
    let result = crate::test_runtime::run(handler.serve_lattice_doq_session(
        &conn,
        &clock,
        NonZeroUsize::new(2).unwrap(),
        BUDGET,
        |error| panic!("connection error was reported as stream-local: {error}"),
    ));
    assert!(matches!(result, Err(Error::Transport(_))));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let log = conn.journal.lock().unwrap();
    assert!(log.sent.is_empty());
    assert_eq!(log.close, [PROTOCOL_ERROR.get()]);
    assert!(log.reset.contains(&(0, REQUEST_CANCELLED.get())));
    assert!(log.reset.contains(&(4, PROTOCOL_ERROR.get())));
}
