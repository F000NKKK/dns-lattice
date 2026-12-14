use super::*;
use crate::test_runtime::drive;
use crate::{
    cache::{CacheConfig, Prefetch},
    engine::{FakeClock, Resolver},
    upstream::UpstreamBackend,
};
use async_lattice::{native::Runtime, runtime::oneshot};
use async_trait::async_trait;
use dns_lattice_core::Result;
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, RData, Rcode, RecordType, ResourceRecord,
    SplitDnsPolicy, UpstreamGroupId,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

struct Backend {
    calls: Arc<AtomicUsize>,
    updated: Mutex<Option<oneshot::Sender<()>>>,
}
#[async_trait]
impl UpstreamBackend for Backend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        if self.calls.fetch_add(1, Ordering::SeqCst) > 0 {
            self.updated
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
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
fn resolver_prefetch_runs_with_native_executor() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let clock = FakeClock::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut runtime = Runtime::new().unwrap();
    let (updated, received) = oneshot::channel();
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(UpstreamGroupId::new("g"))
            .build(),
    )
    .clock(clock.clone())
    .executor(Arc::new(runtime.handle()))
    .cache(CacheConfig::new().prefetch(Some(Prefetch::new().min_hits(1).threshold_percent(10))))
    .backend(
        UpstreamGroupId::new("g"),
        Backend {
            calls: calls.clone(),
            updated: Mutex::new(Some(updated)),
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
    drive(&mut runtime, async {
        resolver.resolve(&query).await.unwrap();
        clock.advance(Duration::from_secs(95));
        resolver.resolve(&query).await.unwrap();
        received.await.expect("background refresh runs");
    });
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn native_timer_and_task_cancellation_work() {
    struct SignalDrop(Option<oneshot::Sender<()>>);
    impl Drop for SignalDrop {
        fn drop(&mut self) {
            self.0.take().unwrap().send(()).unwrap();
        }
    }
    let mut runtime = Runtime::new().unwrap();
    let executor = runtime.handle();
    let (started, started_rx) = oneshot::channel();
    let (dropped, dropped_rx) = oneshot::channel();
    let mut tasks = TaskSet::default();
    tasks.spawn(
        &executor,
        Box::pin(async move {
            let _guard = SignalDrop(Some(dropped));
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        }),
    );
    drive(&mut runtime, started_rx).unwrap();
    drop(tasks);
    drive(&mut runtime, dropped_rx).expect("task cancelled");
    assert_eq!(runtime.task_count(), 0);
    let result = drive(
        &mut runtime,
        timeout(
            &executor,
            Duration::from_millis(10),
            std::future::pending::<()>(),
        ),
    );
    assert_eq!(result, Err(Elapsed));
    let ready = drive(
        &mut runtime,
        timeout(&executor, Duration::from_secs(1), async { 7 }),
    );
    assert_eq!(ready, Ok(7));
}

#[test]
fn shared_runtime_types_have_identical_identity() {
    fn accepts_shared(_: &dyn async_lattice::executor::BackgroundExecutor) {}
    fn accepts_dns(_: &dyn BackgroundExecutor) {}
    let runtime = Runtime::new().unwrap();
    let executor = runtime.handle();
    accepts_shared(&executor);
    accepts_dns(&executor);

    let shared = async_lattice::runtime::semaphore::Semaphore::new(1);
    let same: Arc<runtime::semaphore::Semaphore> = shared;
    assert_eq!(same.available_permits(), 1);
    let result: runtime::timer::TimeoutResult<u8> =
        async_lattice::runtime::timer::TimeoutResult::Value(7);
    assert_eq!(result.ok(), Some(7));
}
