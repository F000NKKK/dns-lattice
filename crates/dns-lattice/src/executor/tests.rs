use super::*;
use crate::{
    cache::{CacheConfig, Prefetch},
    engine::{FakeClock, Resolver},
    upstream::UpstreamBackend,
};
use async_trait::async_trait;
use dns_lattice_core::Result;
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, RData, Rcode, RecordType, ResourceRecord,
    SplitDnsPolicy, UpstreamGroupId,
};
use event_listener::Event;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
};

struct State {
    cancelled: AtomicBool,
    finished: AtomicBool,
    wake: Event,
}
struct ThreadTask(Arc<State>);
impl BackgroundTask for ThreadTask {
    fn is_finished(&self) -> bool {
        self.0.finished.load(Ordering::Acquire)
    }
    fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        self.0.wake.notify(usize::MAX);
    }
}
struct ThreadExecutor;
impl BackgroundExecutor for ThreadExecutor {
    fn spawn(&self, mut task: BoxTask) -> Box<dyn BackgroundTask> {
        let state = Arc::new(State {
            cancelled: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            wake: Event::new(),
        });
        let worker = Arc::clone(&state);
        std::thread::spawn(move || {
            async_io::block_on(async {
                let mut listener = std::pin::pin!(worker.wake.listen());
                std::future::poll_fn(|cx| {
                    if worker.cancelled.load(Ordering::Acquire) {
                        return Poll::Ready(());
                    }
                    if task.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }
                    if listener.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }
                    Poll::Pending
                })
                .await;
            });
            worker.finished.store(true, Ordering::Release);
        });
        Box::new(ThreadTask(state))
    }
    fn sleep(&self, duration: Duration) -> BoxTask {
        Box::pin(async move {
            async_io::Timer::after(duration).await;
        })
    }
}

struct Backend {
    calls: Arc<AtomicUsize>,
    updated: mpsc::Sender<()>,
}
#[async_trait]
impl UpstreamBackend for Backend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if self.calls.fetch_add(1, Ordering::SeqCst) > 0 {
            self.updated.send(()).unwrap();
        }
        let mut result = query.clone();
        result.header.qr = true;
        result.answers.push(ResourceRecord {
            name: query.questions[0].name.clone(),
            rtype: RecordType::A,
            class: Class::In,
            ttl: 100,
            rdata: RData::A(std::net::Ipv4Addr::LOCALHOST),
        });
        Ok(result)
    }
}

#[test]
fn resolver_prefetch_runs_with_non_tokio_executor() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let clock = FakeClock::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let (updated, received) = mpsc::channel();
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(UpstreamGroupId::new("g"))
            .build(),
    )
    .clock(clock.clone())
    .executor(Arc::new(ThreadExecutor))
    .cache(CacheConfig::new().prefetch(Some(Prefetch::new().min_hits(1).threshold_percent(10))))
    .backend(
        UpstreamGroupId::new("g"),
        Backend {
            calls: calls.clone(),
            updated,
        },
    )
    .build();
    let name = Name::from_ascii("example.com").unwrap();
    let query = Message {
        header: Header {
            id: 1,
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
            name,
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    };
    async_io::block_on(resolver.resolve(&query)).unwrap();
    clock.advance(Duration::from_secs(95));
    async_io::block_on(resolver.resolve(&query)).unwrap();
    received
        .recv_timeout(Duration::from_secs(2))
        .expect("background refresh runs");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn non_tokio_timer_and_task_cancellation_work() {
    struct SignalDrop(mpsc::Sender<()>);
    impl Drop for SignalDrop {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
        }
    }
    let executor = ThreadExecutor;
    let (started, started_rx) = mpsc::channel();
    let (dropped, dropped_rx) = mpsc::channel();
    let mut tasks = TaskSet::default();
    tasks.spawn(
        &executor,
        Box::pin(async move {
            let _guard = SignalDrop(dropped);
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        }),
    );
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(tasks);
    dropped_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("task cancelled");
    let result = async_io::block_on(timeout(
        &executor,
        Duration::from_millis(10),
        std::future::pending::<()>(),
    ));
    assert_eq!(result, Err(Elapsed));
    let ready = async_io::block_on(timeout(&executor, Duration::from_secs(1), async { 7 }));
    assert_eq!(ready, Ok(7));
}

#[test]
fn shared_runtime_types_have_identical_identity() {
    fn accepts_shared(_: &dyn async_lattice::executor::BackgroundExecutor) {}
    fn accepts_dns(_: &dyn BackgroundExecutor) {}
    let executor = ThreadExecutor;
    accepts_shared(&executor);
    accepts_dns(&executor);

    let shared = async_lattice::runtime::semaphore::Semaphore::new(1);
    let same: Arc<runtime::semaphore::Semaphore> = shared;
    assert_eq!(same.available_permits(), 1);
    let result: runtime::timer::TimeoutResult<u8> =
        async_lattice::runtime::timer::TimeoutResult::Value(7);
    assert_eq!(result.ok(), Some(7));
}
