use std::{
    future::pending,
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Instant,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use dns_lattice_async::wire::encode_frame_with_id;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};
use futures_util::FutureExt;
use quic_lattice::{model::StreamId, platform::Bidirectional};

use super::*;
use crate::doq::TCP_KEEPALIVE;

struct ManualClock(Arc<Mutex<Instant>>);

impl Clock for ManualClock {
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

#[derive(Default)]
struct Observations {
    writes: Vec<u8>,
    finishes: Vec<u64>,
    stops: Vec<(u64, u64)>,
    resets: Vec<(u64, u64)>,
    connects: u8,
    opens: usize,
    expire_at_connect: Option<(Arc<Mutex<Instant>>, Instant)>,
    expire_at_open: Option<(Arc<Mutex<Instant>>, Instant)>,
    closes: Vec<u64>,
    response_reads: usize,
    expire_at_finish: Option<(Arc<Mutex<Instant>>, Instant)>,
    expire_at_response_eof: Option<(Arc<Mutex<Instant>>, Instant)>,
}

type Journal = Arc<Mutex<Observations>>;

struct Endpoint {
    journal: Journal,
    reply: Vec<u8>,
    fin: bool,
}

struct Conn {
    journal: Journal,
    receiver: Arc<Mutex<Option<Receiver>>>,
}

struct Sender(Journal, StreamId);

struct Receiver {
    id: StreamId,
    journal: Journal,
    reply: Vec<u8>,
    at: usize,
    fin: bool,
}

impl ClientEndpoint for Endpoint {
    type Connection = Conn;

    async fn connect(
        &self,
        remote: SocketAddr,
        expected_name: &str,
        _: Instant,
    ) -> io::Result<Conn> {
        assert_eq!(remote, "[::1]:853".parse().unwrap());
        assert_eq!(expected_name, "resolver.example");
        {
            let mut journal = self.journal.lock().unwrap();
            journal.connects += 1;
            if let Some((clock, deadline)) = journal.expire_at_connect.take() {
                *clock.lock().unwrap() = deadline;
            }
        }
        Ok(Conn {
            journal: Arc::clone(&self.journal),
            receiver: Arc::new(Mutex::new(Some(Receiver {
                id: StreamId::new(0).unwrap(),
                journal: Arc::clone(&self.journal),
                reply: self.reply.clone(),
                at: 0,
                fin: self.fin,
            }))),
        })
    }
}

impl Connection for Conn {
    type Send = Sender;
    type Receive = Receiver;

    async fn open_bi(&self, _: Instant) -> io::Result<Bidirectional<Sender, Receiver>> {
        {
            let mut journal = self.journal.lock().unwrap();
            journal.opens += 1;
            if let Some((clock, deadline)) = journal.expire_at_open.take() {
                *clock.lock().unwrap() = deadline;
            }
        }
        let receiver = self.receiver.lock().unwrap().take().unwrap();
        Ok((Sender(Arc::clone(&self.journal), receiver.id), receiver))
    }

    async fn accept_bi(&self, _: Instant) -> io::Result<Option<Bidirectional<Sender, Receiver>>> {
        unreachable!()
    }

    async fn open_uni(&self, _: Instant) -> io::Result<Sender> {
        unreachable!()
    }

    async fn accept_uni(&self, _: Instant) -> io::Result<Option<Receiver>> {
        unreachable!()
    }

    fn close(&self, code: ApplicationErrorCode) -> io::Result<()> {
        self.journal.lock().unwrap().closes.push(code.get());
        Ok(())
    }
}

impl AsyncWrite for Sender {
    async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = 3.min(data.len());
        self.0.lock().unwrap().writes.extend_from_slice(&data[..n]);
        Ok(n)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SendStream for Sender {
    fn id(&self) -> StreamId {
        self.1
    }

    async fn finish(self) -> io::Result<()> {
        let mut journal = self.0.lock().unwrap();
        journal.finishes.push(self.1.get());
        if let Some((clock, deadline)) = journal.expire_at_finish.take() {
            *clock.lock().unwrap() = deadline;
        }
        Ok(())
    }

    fn reset(self, code: ApplicationErrorCode) -> io::Result<()> {
        self.0
            .lock()
            .unwrap()
            .resets
            .push((self.1.get(), code.get()));
        Ok(())
    }
}

impl AsyncRead for Receiver {
    async fn read_append(&mut self, into: &mut Vec<u8>) -> io::Result<usize> {
        {
            let mut journal = self.journal.lock().unwrap();
            assert!(journal.finishes.contains(&self.id.get()));
            journal.response_reads += 1;
        }
        let chunk = usize::from(self.at != 0) + 1;
        let n = (self.reply.len() - self.at)
            .min(chunk)
            .min(into.capacity() - into.len());
        if n == 0 {
            if !self.fin {
                return pending().await;
            }
            if let Some((clock, deadline)) =
                self.journal.lock().unwrap().expire_at_response_eof.take()
            {
                *clock.lock().unwrap() = deadline;
            }
        }
        into.extend_from_slice(&self.reply[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl ReceiveStream for Receiver {
    fn id(&self) -> StreamId {
        self.id
    }

    fn stop(self, code: ApplicationErrorCode) -> io::Result<()> {
        self.journal
            .lock()
            .unwrap()
            .stops
            .push((self.id.get(), code.get()));
        Ok(())
    }
}

fn query() -> Message {
    Message {
        header: Header {
            id: 912,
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
            name: Name::from_ascii("example.test").unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    }
}

fn response(query: &Message, id: u16) -> Vec<u8> {
    let mut reply = query.clone();
    reply.header.qr = true;
    encode_frame_with_id(&reply, id).unwrap()
}

fn setup(reply: Vec<u8>, fin: bool) -> (LatticeDoqBackend<Endpoint, ManualClock>, Journal) {
    let journal = Journal::default();
    let endpoint = Endpoint {
        reply,
        fin,
        journal: Arc::clone(&journal),
    };
    let clock = ManualClock(Arc::new(Mutex::new(Instant::now())));
    (
        LatticeDoqBackend::new(
            endpoint,
            clock,
            LatticeDoqConfig {
                server: "[::1]:853".parse().unwrap(),
                server_name: "resolver.example".into(),
                timeout: Duration::from_secs(3),
            },
        ),
        journal,
    )
}

#[test]
fn sends_zero_id_and_fin_then_restores_caller_id_after_fragmented_response() {
    let request = query();
    let (backend, journal) = setup(response(&request, 0), true);
    let response = backend.resolve(&request).now_or_never().unwrap().unwrap();
    assert_eq!(response.header.id, 912);
    let journal = journal.lock().unwrap();
    assert_eq!(journal.writes, encode_frame_with_id(&request, 0).unwrap());
    assert_eq!(journal.finishes, [0]);
    assert_eq!(journal.connects, 1);
    assert_eq!(journal.closes, [0]);
}

#[test]
fn short_ready_writes_yield_and_keep_the_original_frame_order() {
    let mut request = query();
    let reply = response(&request, 0);
    let mut edns = dns_lattice_model::Edns::new(1232);
    edns.push_option(dns_lattice_model::EdnsOption::new(12, vec![0; 640]).unwrap());
    request.set_edns(Some(edns));
    let expected = encode_frame_with_id(&request, 0).unwrap();
    for expire in [false, true] {
        let (backend, journal) = setup(reply.clone(), true);
        let mut exchange = std::pin::pin!(backend.resolve(&request));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(exchange.as_mut().poll(&mut cx).is_pending());
        let prefix = {
            let log = journal.lock().unwrap();
            assert!(!log.writes.is_empty() && log.writes.len() < expected.len());
            assert_eq!(log.writes, expected[..log.writes.len()]);
            assert!(log.finishes.is_empty());
            log.writes.len()
        };
        if expire {
            *backend.clock.0.lock().unwrap() += backend.config.timeout;
            assert_eq!(
                exchange.as_mut().poll(&mut cx),
                Poll::Ready(Err(Error::Timeout))
            );
            let log = journal.lock().unwrap();
            assert_eq!(log.writes.len(), prefix);
            assert_eq!(log.resets, [(0, 3)]);
            assert!(log.finishes.is_empty());
        } else {
            let result = (0..10)
                .find_map(|_| match exchange.as_mut().poll(&mut cx) {
                    Poll::Ready(result) => Some(result),
                    Poll::Pending => None,
                })
                .expect("fragmented query did not finish")
                .unwrap();
            assert_eq!(result.header.id, request.header.id);
            let log = journal.lock().unwrap();
            assert_eq!(log.writes, expected);
            assert_eq!(log.finishes, [0]);
            assert!(log.resets.is_empty());
        }
    }
}

#[test]
fn rejects_id_mismatch_short_frame_trailing_data_or_unrelated_answer() {
    let request = query();
    let good = response(&request, 0);
    let mut other = query();
    other.questions[0].name = Name::from_ascii("unrelated.test").unwrap();
    let mut inside = good.clone();
    inside[1] += 1;
    inside.push(0);
    let mut truncated = request.clone();
    truncated.header.truncated = true;
    for wire in [
        response(&request, 1),
        good[..good.len() - 1].to_vec(),
        [good.as_slice(), &[0u8]].concat(),
        [good.as_slice(), good.as_slice()].concat(),
        inside,
        response(&other, 0),
        response(&truncated, 0),
        vec![0, 0],
    ] {
        let (backend, journal) = setup(wire, true);
        assert!(matches!(
            backend.resolve(&request).now_or_never().unwrap(),
            Err(Error::Transport(_))
        ));
        let journal = journal.lock().unwrap();
        assert_eq!(journal.connects, 1);
        assert_eq!(journal.closes, [2]);
    }
}

#[test]
fn connect_at_deadline_does_not_open_a_doq_stream() {
    let query = query();
    let (backend, journal) = setup(response(&query, 0), true);
    let deadline = backend.clock.now() + backend.config.timeout;
    journal.lock().unwrap().expire_at_connect = Some((Arc::clone(&backend.clock.0), deadline));
    assert!(matches!(
        backend.resolve(&query).now_or_never().unwrap(),
        Err(Error::Timeout)
    ));
    let state = journal.lock().unwrap();
    assert_eq!(state.connects, 1);
    assert_eq!(state.opens, 0);
    assert!(state.writes.is_empty());
    assert!(state.resets.is_empty());
    assert!(state.stops.is_empty());
    assert_eq!(state.closes, [REQUEST_CANCELLED.get()]);
}

#[test]
fn open_at_deadline_cancels_returned_halves_without_closing_shared_connection() {
    let query = query();
    let (backend, journal) = setup(response(&query, 0), true);
    let deadline = backend.clock.now() + backend.config.timeout;
    let connection = backend
        .endpoint
        .connect(backend.config.server, &backend.config.server_name, deadline)
        .now_or_never()
        .unwrap()
        .unwrap();
    let mut invalid_id = connection.receiver.lock().unwrap();
    invalid_id.as_mut().unwrap().id = StreamId::new(1).unwrap();
    drop(invalid_id);
    journal.lock().unwrap().expire_at_open = Some((Arc::clone(&backend.clock.0), deadline));

    let result = resolve_lattice_doq_on_connection(
        &connection,
        &backend.clock,
        backend.config.timeout,
        &query,
    )
    .now_or_never()
    .unwrap();
    assert!(matches!(result, Err(Error::Timeout)));
    let state = journal.lock().unwrap();
    assert_eq!(state.opens, 1);
    assert!(state.writes.is_empty());
    assert_eq!(state.resets, [(1, REQUEST_CANCELLED.get())]);
    assert_eq!(state.stops, [(1, REQUEST_CANCELLED.get())]);
    assert!(state.closes.is_empty());
}

#[test]
fn finishing_query_at_deadline_stops_response_without_reading_it() {
    let request = query();
    let (backend, journal) = setup(response(&request, 0), true);
    let deadline = backend.clock.now() + backend.config.timeout;
    journal.lock().unwrap().expire_at_finish = Some((Arc::clone(&backend.clock.0), deadline));
    let connection = backend
        .endpoint
        .connect(backend.config.server, &backend.config.server_name, deadline)
        .now_or_never()
        .unwrap()
        .unwrap();

    assert_eq!(
        resolve_lattice_doq_on_connection(
            &connection,
            &backend.clock,
            backend.config.timeout,
            &request,
        )
        .now_or_never(),
        Some(Err(Error::Timeout)),
    );
    let log = journal.lock().unwrap();
    assert_eq!(log.writes, encode_frame_with_id(&request, 0).unwrap());
    assert_eq!(log.finishes, [0]);
    assert_eq!(log.response_reads, 0);
    assert_eq!(log.stops, [(0, 3)]);
    assert!(log.resets.is_empty() && log.closes.is_empty());
}

#[test]
fn complete_payload_without_fin_cannot_escape_deadline() {
    let request = query();
    let (backend, journal) = setup(response(&request, 0), false);
    let mut future = backend.resolve(&request);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut cx).is_pending());
    assert!(journal.lock().unwrap().closes.is_empty());
    *backend.clock.0.lock().unwrap() += backend.config.timeout;
    assert!(matches!(
        future.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Timeout))
    ));
    assert_eq!(journal.lock().unwrap().closes, [3]);
}

#[test]
fn dropping_exchange_closes_pending_connection_once() {
    let request = query();
    let (backend, journal) = setup(response(&request, 0), false);
    let mut future = backend.resolve(&request);
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(future);
    assert_eq!(journal.lock().unwrap().closes, [3]);
}

#[test]
fn rejects_zone_transfers_and_zero_budget_without_connecting() {
    let mut request = query();
    let (mut backend, journal) = setup(vec![], true);
    for id in [251, 252] {
        request.questions[0].qtype = RecordType::Other(id);
        assert!(matches!(
            backend.resolve(&request).now_or_never().unwrap(),
            Err(Error::Transport(_))
        ));
    }
    request.questions[0].qtype = RecordType::A;
    backend.config.timeout = Duration::ZERO;
    assert!(matches!(
        backend.resolve(&request).now_or_never().unwrap(),
        Err(Error::Timeout)
    ));
    assert_eq!(journal.lock().unwrap().connects, 0);
}

#[test]
fn rejects_tcp_keepalive_in_both_directions_without_rejecting_other_edns_options() {
    use dns_lattice_model::{Edns, EdnsOption};

    let request = query();
    let mut with_opt = request.clone();
    let mut edns = Edns::new(1232);
    edns.push_option(EdnsOption::new(12, vec![0; 8]).unwrap());
    with_opt.set_edns(Some(edns.clone()));
    let (backend, _) = setup(response(&with_opt, 0), true);
    assert!(backend.resolve(&with_opt).now_or_never().unwrap().is_ok());

    edns.push_option(EdnsOption::new(TCP_KEEPALIVE, vec![]).unwrap());
    with_opt.set_edns(Some(edns.clone()));
    let (backend, journal) = setup(response(&with_opt, 0), true);
    assert!(matches!(
        backend.resolve(&with_opt).now_or_never().unwrap(),
        Err(Error::Transport(_))
    ));
    assert_eq!(journal.lock().unwrap().connects, 0);
    assert!(matches!(
        backend.resolve(&request).now_or_never().unwrap(),
        Err(Error::Transport(_))
    ));
    assert_eq!(journal.lock().unwrap().closes, [2]);
}

#[test]
fn resolver_routes_parallel_queries_through_the_same_doq_connection() {
    use crate::engine::Resolver;
    use dns_lattice_model::{SplitDnsPolicy, UpstreamGroupId};

    let first = query();
    let mut second = query();
    second.header.id = 730;
    second.questions[0].name = Name::from_ascii("routed.example").unwrap();
    let (fresh, journal) = setup(response(&first, 0), false);
    let conn = fresh
        .endpoint
        .connect(
            fresh.config.server,
            &fresh.config.server_name,
            fresh.clock.now(),
        )
        .now_or_never()
        .unwrap()
        .unwrap();
    let next = Arc::clone(&conn.receiver);
    let time = Arc::clone(&fresh.clock.0);
    let budget = fresh.config.timeout;
    let group = UpstreamGroupId::new("primary-doq");
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(group.clone())
            .build(),
    )
    .backend(
        group,
        LatticeDoqOnConnection::new(conn, fresh.clock, budget),
    )
    .build();
    let mut stalled = std::pin::pin!(resolver.resolve(&first));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stalled.as_mut().poll(&mut cx).is_pending());

    *next.lock().unwrap() = Some(Receiver {
        id: StreamId::new(4).unwrap(),
        journal: Arc::clone(&journal),
        reply: response(&second, 0),
        at: 0,
        fin: true,
    });
    let second_answer = resolver.resolve(&second).now_or_never().unwrap().unwrap();
    assert_eq!(second_answer.header.id, 730);
    assert_eq!(second_answer.questions, second.questions);
    *time.lock().unwrap() += budget;
    assert_eq!(
        stalled.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Timeout))
    );

    let log = journal.lock().unwrap();
    assert_eq!(log.connects, 1);
    assert_eq!(log.finishes, [0, 4]);
    assert_eq!(log.stops, [(0, 3)]);
    assert!(log.resets.is_empty());
    assert!(log.closes.is_empty());
}

#[test]
fn resolver_falls_back_after_a_doq_stream_timeout_and_reuses_primary() {
    use crate::{
        engine::Resolver,
        upstream::{NameServerBalancer, NameServerPool},
    };
    use dns_lattice_model::{SplitDnsPolicy, UpstreamGroupId};

    struct StartWithPrimary;
    impl NameServerBalancer for StartWithPrimary {
        fn select(&self, _: usize) -> usize {
            0
        }
    }

    let first = query();
    let mut second = query();
    second.header.id = 730;
    second.questions[0].name = Name::from_ascii("next.example").unwrap();
    let (fresh, primary_log) = setup(response(&first, 0), false);
    let time = Arc::clone(&fresh.clock.0);
    let budget = fresh.config.timeout;
    let conn = fresh
        .endpoint
        .connect(
            fresh.config.server,
            &fresh.config.server_name,
            fresh.clock.now(),
        )
        .now_or_never()
        .unwrap()
        .unwrap();
    let next = Arc::clone(&conn.receiver);
    let (secondary, secondary_log) = setup(response(&first, 0), true);
    let pool = NameServerPool::new(LatticeDoqOnConnection::new(conn, fresh.clock, budget))
        .with_backend(secondary)
        .with_balancer(StartWithPrimary);
    let group = UpstreamGroupId::new("failover-doq");
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(group.clone())
            .build(),
    )
    .backend(group, pool)
    .build();

    let mut stalled = std::pin::pin!(resolver.resolve(&first));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stalled.as_mut().poll(&mut cx).is_pending());
    assert_eq!(secondary_log.lock().unwrap().connects, 0);
    *time.lock().unwrap() += budget;
    let Poll::Ready(Ok(answer)) = stalled.as_mut().poll(&mut cx) else {
        panic!("resolver did not get the answer from the secondary");
    };
    assert_eq!(answer.header.id, first.header.id);
    assert_eq!(answer.questions, first.questions);
    assert_eq!(secondary_log.lock().unwrap().connects, 1);

    *next.lock().unwrap() = Some(Receiver {
        id: StreamId::new(4).unwrap(),
        journal: Arc::clone(&primary_log),
        reply: response(&second, 0),
        at: 0,
        fin: true,
    });
    let answer = resolver.resolve(&second).now_or_never().unwrap().unwrap();
    assert_eq!(answer.header.id, second.header.id);
    assert_eq!(answer.questions, second.questions);
    assert_eq!(secondary_log.lock().unwrap().connects, 1);
    let log = primary_log.lock().unwrap();
    assert_eq!(log.connects, 1);
    assert_eq!(log.finishes, [0, 4]);
    assert_eq!(log.stops, [(0, REQUEST_CANCELLED.get())]);
    assert!(log.resets.is_empty() && log.closes.is_empty());
}

#[test]
fn cancelling_a_doq_leader_promotes_its_follower_on_the_same_connection() {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        task::Wake,
    };

    use crate::engine::Resolver;
    use dns_lattice_model::{SplitDnsPolicy, UpstreamGroupId};

    #[derive(Default)]
    struct FollowerWake(AtomicBool);

    impl Wake for FollowerWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let first = query();
    let mut second = first.clone();
    second.header.id = first.header.id.wrapping_add(1);
    let (fresh, journal) = setup(response(&first, 0), false);
    let conn = fresh
        .endpoint
        .connect(
            fresh.config.server,
            &fresh.config.server_name,
            fresh.clock.now(),
        )
        .now_or_never()
        .unwrap()
        .unwrap();
    let next = Arc::clone(&conn.receiver);
    let group = UpstreamGroupId::new("coalesced-doq");
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(group.clone())
            .build(),
    )
    .backend(
        group,
        LatticeDoqOnConnection::new(conn, fresh.clock, fresh.config.timeout),
    )
    .build();

    let awakened = Arc::new(FollowerWake::default());
    let waker = Waker::from(Arc::clone(&awakened));
    let mut follower_cx = Context::from_waker(&waker);
    let mut leader = Box::pin(resolver.resolve(&first));
    let mut follower = Box::pin(resolver.resolve(&second));
    assert!(
        leader
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(follower.as_mut().poll(&mut follower_cx).is_pending());
    assert_eq!(resolver.cache_stats().coalesced(), 1);
    assert_eq!(journal.lock().unwrap().finishes, [0]);

    awakened.0.store(false, Ordering::Relaxed);
    drop(leader);
    assert!(awakened.0.load(Ordering::Relaxed));
    assert_eq!(
        journal.lock().unwrap().stops,
        [(0, REQUEST_CANCELLED.get())]
    );
    *next.lock().unwrap() = Some(Receiver {
        id: StreamId::new(4).unwrap(),
        journal: Arc::clone(&journal),
        reply: response(&second, 0),
        at: 0,
        fin: true,
    });
    let Poll::Ready(Ok(answer)) = follower.as_mut().poll(&mut follower_cx) else {
        panic!("cancelled leader did not hand off to the waiting caller");
    };
    assert_eq!(answer.header.id, second.header.id);
    assert_eq!(answer.questions, second.questions);

    let log = journal.lock().unwrap();
    assert_eq!(log.connects, 1);
    assert_eq!(log.finishes, [0, 4]);
    assert_eq!(log.stops, [(0, REQUEST_CANCELLED.get())]);
    assert!(log.resets.is_empty() && log.closes.is_empty());
}

#[test]
fn shared_connection_keeps_second_stream_alive_when_first_times_out() {
    let first = query();
    let mut second = query();
    second.header.id = 730;
    second.questions[0].name = Name::from_ascii("second.example").unwrap();
    let (backend, journal) = setup(response(&first, 0), false);
    let conn = backend
        .endpoint
        .connect(
            backend.config.server,
            &backend.config.server_name,
            backend.clock.now(),
        )
        .now_or_never()
        .unwrap()
        .unwrap();
    let mut stalled = std::pin::pin!(resolve_lattice_doq_on_connection(
        &conn,
        &backend.clock,
        backend.config.timeout,
        &first,
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stalled.as_mut().poll(&mut cx).is_pending());

    *conn.receiver.lock().unwrap() = Some(Receiver {
        id: StreamId::new(4).unwrap(),
        journal: Arc::clone(&journal),
        reply: response(&second, 0),
        at: 0,
        fin: true,
    });
    let answer =
        resolve_lattice_doq_on_connection(&conn, &backend.clock, backend.config.timeout, &second)
            .now_or_never()
            .unwrap()
            .unwrap();
    assert_eq!(answer.header.id, 730);
    assert_eq!(answer.questions, second.questions);
    *backend.clock.0.lock().unwrap() += backend.config.timeout;
    assert!(matches!(
        stalled.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Timeout))
    ));
    let log = journal.lock().unwrap();
    assert_eq!(log.connects, 1);
    assert_eq!(log.finishes, [0, 4]);
    assert_eq!(log.stops, [(0, 3)]);
    assert!(log.resets.is_empty());
    assert!(log.closes.is_empty());
}

#[test]
fn response_eof_at_deadline_cancels_only_its_stream() {
    let first = query();
    let mut second = query();
    second.header.id = 730;
    let mut incomplete = response(&first, 0);
    incomplete.pop();
    let (backend, journal) = setup(incomplete, true);
    let deadline = backend.clock.now() + backend.config.timeout;
    journal.lock().unwrap().expire_at_response_eof = Some((Arc::clone(&backend.clock.0), deadline));
    let conn = backend
        .endpoint
        .connect(backend.config.server, &backend.config.server_name, deadline)
        .now_or_never()
        .unwrap()
        .unwrap();
    let resolve = |request| {
        resolve_lattice_doq_on_connection(&conn, &backend.clock, backend.config.timeout, request)
            .now_or_never()
            .unwrap()
    };
    assert_eq!(resolve(&first), Err(Error::Timeout));
    {
        let log = journal.lock().unwrap();
        assert!(log.closes.is_empty());
        assert_eq!(log.stops, [(0, 3)]);
    }

    *conn.receiver.lock().unwrap() = Some(Receiver {
        id: StreamId::new(4).unwrap(),
        journal: Arc::clone(&journal),
        reply: response(&second, 0),
        at: 0,
        fin: true,
    });
    let answer = resolve(&second).unwrap();
    assert_eq!(answer.header.id, 730);
    assert_eq!(answer.questions, second.questions);
    let log = journal.lock().unwrap();
    assert_eq!(log.connects, 1);
    assert_eq!(log.finishes, [0, 4]);
    assert!(log.closes.is_empty() && log.resets.is_empty());
}

#[test]
fn shared_connection_is_closed_only_for_protocol_failure() {
    let request = query();
    let (backend, journal) = setup(response(&request, 8), true);
    let conn = backend
        .endpoint
        .connect(
            backend.config.server,
            &backend.config.server_name,
            backend.clock.now(),
        )
        .now_or_never()
        .unwrap()
        .unwrap();
    assert!(matches!(
        resolve_lattice_doq_on_connection(&conn, &backend.clock, backend.config.timeout, &request)
            .now_or_never()
            .unwrap(),
        Err(Error::Transport(_))
    ));
    assert_eq!(journal.lock().unwrap().closes, [2]);
}

#[test]
fn rejects_a_nonzero_response_id_without_waiting_for_the_payload_or_fin() {
    let request = query();
    let mut reply = response(&request, 0x1234);
    reply.truncate(4);
    let (backend, journal) = setup(reply, false);
    assert!(matches!(
        backend.resolve(&request).now_or_never(),
        Some(Err(Error::Transport(message))) if message == "DoQ message ID is not zero"
    ));
    let log = journal.lock().unwrap();
    assert_eq!(log.response_reads, 3);
    assert_eq!(log.stops, [(0, 2)]);
    assert_eq!(log.closes, [2]);
}

#[test]
fn wrong_opcode_in_complete_response_closes_the_shared_connection() {
    let request = query();
    let mut reply = request.clone();
    reply.header.opcode = Opcode::Notify;
    let (backend, journal) = setup(response(&reply, 0), true);
    let deadline = backend.clock.now() + backend.config.timeout;
    let conn = backend
        .endpoint
        .connect(backend.config.server, &backend.config.server_name, deadline)
        .now_or_never()
        .unwrap()
        .unwrap();
    assert!(matches!(
        resolve_lattice_doq_on_connection(&conn, &backend.clock, backend.config.timeout, &request)
            .now_or_never()
            .unwrap(),
        Err(Error::Transport(message)) if message.contains("opcode")
    ));
    assert_eq!(journal.lock().unwrap().closes, [2]);
}
