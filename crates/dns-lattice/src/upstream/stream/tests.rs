use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

use dns_lattice_model::{Class, Header, Name, Question, Rcode, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::{advance, sleep};

use super::super::pool::recorder::Recorder;
use super::*;
use crate::observability::{ObservabilitySink, PoolCloseReason, PoolEvent};

#[test]
fn closing_a_stream_wakes_all_live_listeners_without_tokio() {
    use std::task::{Context, Poll, Waker};

    let shared = ConnShared {
        state: Mutex::new(ConnState {
            table: PendingTable::new(1, Duration::from_secs(1)),
            closed: false,
            slack: 0,
            slack_cap: 0,
        }),
        dead: AtomicBool::new(false),
        peer_closed: AtomicBool::new(false),
        answered: AtomicBool::new(false),
        next_serial: AtomicU64::new(0),
        closed: Completion::new(),
    };
    let mut first = Box::pin(shared.wait_closed());
    let mut cancelled = Box::pin(shared.wait_closed());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));
    assert!(matches!(
        cancelled.as_mut().poll(&mut context),
        Poll::Pending
    ));
    drop(cancelled);
    shared.fail(&Failure::closed("test"));
    async_io::block_on(first);
    async_io::block_on(shared.wait_closed());
}

#[test]
fn stream_failure_delivers_pending_query_without_tokio() {
    use std::task::{Context, Poll, Waker};

    let (tx, rx) = oneshot::channel();
    let mut table = PendingTable::new(1, Duration::from_secs(1));
    assert!(
        table
            .register(Waiter { serial: 0, tx }, Instant::now())
            .is_ok()
    );
    let shared = ConnShared {
        state: Mutex::new(ConnState {
            table,
            closed: false,
            slack: 0,
            slack_cap: 0,
        }),
        dead: AtomicBool::new(false),
        peer_closed: AtomicBool::new(false),
        answered: AtomicBool::new(false),
        next_serial: AtomicU64::new(0),
        closed: Completion::new(),
    };
    let mut rx = Box::pin(rx);
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(rx.as_mut().poll(&mut context), Poll::Pending));
    shared.fail(&Failure::closed("connection lost"));
    assert!(
        matches!(async_io::block_on(rx), Ok(Err(Failure { error: Error::Transport(message), connection_level: true })) if message == "connection lost")
    );
}

#[test]
fn cancelled_waiter_wakes_its_receiver_outside_connection_lock() {
    use std::sync::Weak;
    use std::task::{Context, Poll, Wake, Waker};

    struct LockProbe {
        shared: Weak<ConnShared>,
        unlocked: AtomicBool,
    }
    impl Wake for LockProbe {
        fn wake(self: Arc<Self>) {
            let shared = self.shared.upgrade().unwrap();
            self.unlocked
                .store(shared.state.try_lock().is_ok(), Ordering::Release);
        }
    }

    let (tx, rx) = oneshot::channel();
    let mut table = PendingTable::with_start(1, Duration::from_secs(5), 0);
    let id = table
        .register(Waiter { serial: 0, tx }, Instant::now())
        .ok()
        .unwrap();
    let shared = Arc::new(ConnShared {
        state: Mutex::new(ConnState {
            table,
            closed: false,
            slack: 0,
            slack_cap: 1,
        }),
        dead: AtomicBool::new(false),
        peer_closed: AtomicBool::new(false),
        answered: AtomicBool::new(false),
        next_serial: AtomicU64::new(1),
        closed: Completion::new(),
    });
    let probe = Arc::new(LockProbe {
        shared: Arc::downgrade(&shared),
        unlocked: AtomicBool::new(false),
    });
    let waker = Waker::from(Arc::clone(&probe));
    let mut rx = std::pin::pin!(rx);
    assert!(matches!(
        rx.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));

    drop(PendingGuard {
        shared: Arc::clone(&shared),
        id,
        serial: 0,
        armed: true,
    });

    assert!(probe.unlocked.load(Ordering::Acquire));
    assert!(matches!(
        rx.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Ready(Err(_))
    ));
    assert_eq!(lock(&shared.state).slack, 1);
}

// ---- wire helpers ---------------------------------------------------------

fn query_for(name: &str) -> Message {
    Message {
        header: Header {
            id: 11,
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

fn answer_to(query: &Message) -> Message {
    let mut answer = query.clone();
    answer.header.qr = true;
    answer
}

async fn read_query(stream: &mut DuplexStream) -> Option<Message> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await.ok()?;
    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut payload).await.ok()?;
    Some(Message::decode(&payload).unwrap())
}

async fn write_message(stream: &mut DuplexStream, message: &Message) {
    let payload = message.encode().unwrap();
    let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    let _ = stream.write_all(&frame).await;
}

// ---- scripted servers -----------------------------------------------------

/// What a scripted server does on one connection; `index` counts
/// connections from 0.
type Script = Arc<
    dyn Fn(usize, DuplexStream) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

struct Scripted {
    script: Script,
    accepted: Arc<AtomicUsize>,
}

impl StreamOpen for Scripted {
    type Stream = DuplexStream;

    async fn open(&self) -> Result<DuplexStream> {
        let index = self.accepted.fetch_add(1, Ordering::SeqCst);
        let (client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn((self.script)(index, server));
        Ok(client)
    }
}

fn script<F, Fut>(f: F) -> Script
where
    F: Fn(usize, DuplexStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    Arc::new(move |i, s| Box::pin(f(i, s)))
}

const READ_TIMEOUT: Duration = Duration::from_secs(2);

struct Harness {
    pool: Arc<StreamPool<Scripted>>,
    accepted: Arc<AtomicUsize>,
}

fn harness(config: PoolConfig, script: Script) -> Harness {
    let accepted = Arc::new(AtomicUsize::new(0));
    let pool = Arc::new(StreamPool::new(
        config,
        Scripted {
            script,
            accepted: Arc::clone(&accepted),
        },
        READ_TIMEOUT,
        Duration::from_secs(10),
        "tcp",
        "192.0.2.1:53",
    ));
    Harness { pool, accepted }
}

impl Harness {
    async fn ask(&self, name: &str) -> Result<Message> {
        self.pool.query(&query_for(name)).await
    }

    fn stats(&self) -> PoolStats {
        self.pool.stats()
    }
}

/// Answers every query at once.
fn echo() -> Script {
    script(|_, mut s| async move {
        while let Some(query) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&query)).await;
        }
    })
}

async fn settle() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

// ---- reuse, pipelining, remapping -----------------------------------------

#[tokio::test(start_paused = true)]
async fn sequential_queries_share_one_connection() {
    let h = harness(PoolConfig::new(), echo());
    for i in 0..5 {
        let name = format!("n{i}.example");
        let answer = h.ask(&name).await.unwrap();
        assert_eq!(answer.questions, query_for(&name).questions);
        assert_eq!(answer.header.id, 11, "the caller's id is restored");
    }
    let stats = h.stats();
    assert_eq!(h.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.queries(), 5);
    assert_eq!(stats.reused_queries(), 4);
    assert_eq!(stats.retries(), 0);
    assert_eq!(stats.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn out_of_order_answers_reach_their_own_callers_even_with_equal_client_ids() {
    const N: usize = 8;
    // Collects N queries, then answers them in reverse order.
    let reversed = script(|_, mut s| async move {
        let mut seen = VecDeque::new();
        while seen.len() < N {
            let Some(q) = read_query(&mut s).await else {
                return;
            };
            seen.push_back(q);
        }
        while let Some(q) = seen.pop_back() {
            write_message(&mut s, &answer_to(&q)).await;
        }
        while read_query(&mut s).await.is_some() {}
    });
    let h = harness(PoolConfig::new().max_connections(1), reversed);
    let calls = (0..N).map(|i| {
        let pool = Arc::clone(&h.pool);
        tokio::spawn(async move {
            // Every caller uses message id 11.
            let name = format!("q{i}.example");
            let answer = pool.query(&query_for(&name)).await.unwrap();
            (name, answer)
        })
    });
    for call in calls.collect::<Vec<_>>() {
        let (name, answer) = call.await.unwrap();
        assert_eq!(answer.questions, query_for(&name).questions);
        assert_eq!(answer.header.id, 11);
    }
    assert_eq!(h.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(h.stats().unsolicited(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_pipelined_burst_is_bounded_by_the_connection_limits() {
    // 2 slots in total: the third call waits for a free slot.
    let slow = script(|_, mut s| async move {
        while let Some(q) = read_query(&mut s).await {
            sleep(Duration::from_millis(500)).await;
            write_message(&mut s, &answer_to(&q)).await;
        }
    });
    let h = harness(PoolConfig::new().max_connections(1).max_in_flight(2), slow);
    let calls: Vec<_> = (0..3)
        .map(|i| {
            let pool = Arc::clone(&h.pool);
            tokio::spawn(async move { pool.query(&query_for(&format!("b{i}.example"))).await })
        })
        .collect();
    settle().await;
    assert_eq!(h.stats().in_flight(), 2, "at most max_in_flight admitted");
    for call in calls {
        call.await.unwrap().unwrap();
    }
    let stats = h.stats();
    assert!(stats.queued() >= 1, "{stats:?}");
    assert_eq!(stats.in_flight(), 0);
    assert_eq!(stats.connections_opened(), 1);
}

#[tokio::test(start_paused = true)]
async fn load_scales_the_pool_up_to_max_connections() {
    let slow = script(|_, mut s| async move {
        while let Some(q) = read_query(&mut s).await {
            sleep(Duration::from_millis(100)).await;
            write_message(&mut s, &answer_to(&q)).await;
        }
    });
    let h = harness(PoolConfig::new().max_connections(3).max_in_flight(4), slow);
    let calls: Vec<_> = (0..12)
        .map(|i| {
            let pool = Arc::clone(&h.pool);
            tokio::spawn(async move { pool.query(&query_for(&format!("s{i}.example"))).await })
        })
        .collect();
    for call in calls {
        call.await.unwrap().unwrap();
    }
    assert_eq!(h.stats().connections_opened(), 3);
    assert_eq!(h.accepted.load(Ordering::SeqCst), 3);
}

// ---- connection loss and the retry rule -----------------------------------

/// Answers `answers` queries, then closes the connection without
/// answering the next one (it reads it first).
fn close_on_query(answers: usize) -> Script {
    script(move |_, mut s| async move {
        for _ in 0..answers {
            let Some(q) = read_query(&mut s).await else {
                return;
            };
            write_message(&mut s, &answer_to(&q)).await;
        }
        let _ = read_query(&mut s).await;
        drop(s);
    })
}

/// First connection: `close_on_query(first)`; later connections: echo.
fn flaky_then_good(first: usize) -> Script {
    let flaky = close_on_query(first);
    let good = echo();
    script(move |i, s| if i == 0 { flaky(i, s) } else { good(i, s) })
}

#[tokio::test(start_paused = true)]
async fn a_reused_connection_that_closes_with_a_query_in_flight_is_retried_once() {
    let h = harness(PoolConfig::new(), flaky_then_good(1));
    h.ask("a.example").await.unwrap();
    let answer = h
        .ask("b.example")
        .await
        .expect("retried on a fresh connection");
    assert_eq!(answer.questions, query_for("b.example").questions);
    let stats = h.stats();
    assert_eq!(stats.retries(), 1);
    assert_eq!(stats.connections_opened(), 2);
    assert_eq!(stats.closed_error(), 1);
    assert_eq!(h.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_fresh_connection_that_closes_is_not_retried() {
    let h = harness(PoolConfig::new(), close_on_query(0));
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    let stats = h.stats();
    assert_eq!(stats.retries(), 0);
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.closed_error(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_retry_that_fails_returns_the_transport_error() {
    // The first connection answers once and then closes on the next
    // query; the replacement closes on its first query too.
    let first = close_on_query(1);
    let later = close_on_query(0);
    let h = harness(
        PoolConfig::new(),
        script(move |i, s| if i == 0 { first(i, s) } else { later(i, s) }),
    );
    h.ask("a.example").await.unwrap();
    let err = h.ask("b.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    let stats = h.stats();
    assert_eq!(stats.retries(), 1, "retried exactly once");
    assert_eq!(stats.connections_opened(), 2);
}

fn observed(script: Script) -> (Harness, Arc<Recorder>) {
    let recorder = Recorder::new();
    let sink: Arc<dyn ObservabilitySink> = recorder.clone();
    (
        harness(PoolConfig::new().observability_sink(sink), script),
        recorder,
    )
}

fn opened() -> PoolEvent {
    PoolEvent::ConnectionOpened {
        transport: "tcp",
        server: "192.0.2.1:53".to_string(),
    }
}

fn closed(reason: PoolCloseReason) -> PoolEvent {
    PoolEvent::ConnectionClosed {
        transport: "tcp",
        server: "192.0.2.1:53".to_string(),
        reason,
    }
}

#[tokio::test(start_paused = true)]
async fn a_retry_reports_the_peer_close_the_retry_and_the_new_connection() {
    let (h, recorder) = observed(flaky_then_good(1));
    h.ask("a.example").await.unwrap();
    assert_eq!(recorder.events(), vec![opened()]);
    h.ask("b.example").await.unwrap();
    assert_eq!(
        recorder.events(),
        vec![
            opened(),
            closed(PoolCloseReason::PeerClosed),
            PoolEvent::QueryRetried {
                transport: "tcp",
                server: "192.0.2.1:53".to_string(),
            },
            opened(),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_fresh_connection_that_closes_reports_the_close_but_no_retry() {
    let (h, recorder) = observed(close_on_query(0));
    h.ask("a.example").await.unwrap_err();
    assert_eq!(
        recorder.events(),
        vec![opened(), closed(PoolCloseReason::PeerClosed)]
    );
}

#[tokio::test(start_paused = true)]
async fn a_query_that_is_not_opcode_query_reports_no_retry() {
    let (h, recorder) = observed(flaky_then_good(1));
    h.ask("a.example").await.unwrap();
    let mut notify = query_for("b.example");
    notify.header.opcode = Opcode::Notify;
    h.pool.query(&notify).await.unwrap_err();
    assert_eq!(recorder.retried(), 0);
    assert_eq!(recorder.opened(), 1);
    assert_eq!(recorder.closed(), vec![PoolCloseReason::PeerClosed]);
}

#[tokio::test(start_paused = true)]
async fn a_protocol_failure_is_an_error_close_not_a_peer_close() {
    // The upstream answers with a frame too short to hold a message id
    // and keeps the connection open.
    let garbage = script(|_, mut s| async move {
        let _ = read_query(&mut s).await;
        let _ = s.write_all(&[0, 1, 0xff]).await;
        let _ = read_query(&mut s).await;
    });
    let (h, recorder) = observed(garbage);
    h.ask("a.example").await.unwrap_err();
    assert_eq!(
        recorder.events(),
        vec![opened(), closed(PoolCloseReason::Error)]
    );
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_reports_an_idle_close_and_a_dropped_pool_a_shutdown() {
    let recorder = Recorder::new();
    let sink: Arc<dyn ObservabilitySink> = recorder.clone();
    let h = harness(
        PoolConfig::new()
            .idle_timeout(Duration::from_secs(20))
            .observability_sink(sink),
        echo(),
    );
    h.ask("a.example").await.unwrap();
    advance(Duration::from_secs(21)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(recorder.closed(), vec![PoolCloseReason::Idle]);
    h.ask("b.example").await.unwrap();
    assert_eq!(recorder.opened(), 2);
    let Harness { pool, accepted: _ } = h;
    drop(pool);
    assert_eq!(
        recorder.closed(),
        vec![PoolCloseReason::Idle, PoolCloseReason::Shutdown]
    );
}

#[tokio::test(start_paused = true)]
async fn queries_on_a_reused_connection_report_no_events() {
    let (h, recorder) = observed(echo());
    for name in ["a.example", "b.example", "c.example", "d.example"] {
        h.ask(name).await.unwrap();
    }
    assert_eq!(recorder.events(), vec![opened()]);
}

#[tokio::test(start_paused = true)]
async fn a_query_that_is_not_opcode_query_is_never_retried() {
    let h = harness(PoolConfig::new(), flaky_then_good(1));
    h.ask("a.example").await.unwrap();
    let mut notify = query_for("b.example");
    notify.header.opcode = Opcode::Notify;
    let err = h.pool.query(&notify).await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    assert_eq!(h.stats().retries(), 0);
    assert_eq!(h.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_connection_closed_while_idle_is_replaced_without_failing_a_query() {
    // Answers one query and drops the connection while it is idle.
    let one_shot = script(|_, mut s| async move {
        if let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&q)).await;
        }
        drop(s);
    });
    let h = harness(PoolConfig::new(), one_shot);
    for i in 0..4 {
        h.ask(&format!("i{i}.example"))
            .await
            .expect("transparent reconnect");
        settle().await;
    }
    let stats = h.stats();
    assert_eq!(stats.connections_opened(), 4);
    assert!(stats.retries() <= 3, "{stats:?}");
}

#[tokio::test(start_paused = true)]
async fn a_connection_closed_in_the_middle_of_a_frame_is_a_connection_failure() {
    // The first connection answers once, then writes half a frame and
    // closes; later ones echo.
    let half = script(|i, mut s| async move {
        if i > 0 {
            while let Some(q) = read_query(&mut s).await {
                write_message(&mut s, &answer_to(&q)).await;
            }
            return;
        }
        if let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&q)).await;
        }
        let _ = read_query(&mut s).await;
        let _ = s.write_all(&[0, 100, 1, 2, 3]).await;
        drop(s);
    });
    let h = harness(PoolConfig::new(), half);
    h.ask("a.example").await.unwrap();
    h.ask("b.example")
        .await
        .expect("a reused connection is retried");
    assert_eq!(h.stats().retries(), 1);

    // On a fresh connection the same failure is final.
    let fresh_half = script(|_, mut s| async move {
        let _ = read_query(&mut s).await;
        let _ = s.write_all(&[0, 100, 1, 2, 3]).await;
        drop(s);
    });
    let h = harness(PoolConfig::new(), fresh_half);
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    assert_eq!(h.stats().retries(), 0);
}

// ---- timeouts -------------------------------------------------------------

#[path = "tests_remaining.rs"]
mod remaining;

#[tokio::test]
async fn shared_fifo_writer_drains_owned_frames_in_order() {
    let (sender, queue) = fifo::bounded(3);
    let expected = [0, 1, 7, 0, 2, 8, 9, 0, 1, 10];
    sender.try_send(vec![0, 1, 7]).unwrap();
    sender.try_send(vec![0, 2, 8, 9]).unwrap();
    sender.try_send(vec![0, 1, 10]).unwrap();
    drop(sender);

    let shared = Arc::new(ConnShared {
        state: Mutex::new(ConnState {
            table: PendingTable::new(3, Duration::from_secs(1)),
            closed: false,
            slack: 0,
            slack_cap: 0,
        }),
        dead: AtomicBool::new(false),
        peer_closed: AtomicBool::new(false),
        answered: AtomicBool::new(false),
        next_serial: AtomicU64::new(0),
        closed: Completion::new(),
    });
    let (writer, mut reader) = tokio::io::duplex(64);
    run_writer(Writer(writer), queue, shared, Duration::from_secs(1)).await;
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, expected);
}
