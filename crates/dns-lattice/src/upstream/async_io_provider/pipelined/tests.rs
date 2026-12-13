use super::*;
use std::{
    future::{Future, poll_fn},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use async_lattice::{
    executor::{BackgroundTask, BoxTask, TaskSpawner},
    runtime::timer::Clock,
};
use dns_lattice_model::Message;

use crate::upstream::{ByteStream, PipelinedStreamBackend, PoolConfig, UpstreamBackend};
use super::super::{Tcp, tests::query};

struct Task {
    future: BoxTask,
    finished: Arc<AtomicBool>,
}

struct Handle(Arc<AtomicBool>);

impl BackgroundTask for Handle {
    fn is_finished(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct TestRuntime {
    tasks: Mutex<Vec<Task>>,
}

impl TaskSpawner for TestRuntime {
    type Handle = Handle;

    fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) -> Handle {
        let finished = Arc::new(AtomicBool::new(false));
        self.tasks.lock().unwrap().push(Task {
            future: Box::pin(task),
            finished: Arc::clone(&finished),
        });
        Handle(finished)
    }
}

impl Clock for TestRuntime {
    fn now(&self) -> Instant {
        Instant::now()
    }

    async fn sleep_until(&self, deadline: Instant) {
        async_io::Timer::at(deadline).await;
    }
}

impl TestRuntime {
    // All tasks use the outer executor's waker. Poll without holding the
    // scheduler lock so a task can schedule another task.
    fn tick(&self, cx: &mut Context<'_>) {
        let mut tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        tasks.retain_mut(|task| {
            if task.finished.load(Ordering::Acquire) {
                return false;
            }
            if task.future.as_mut().poll(cx).is_ready() {
                task.finished.store(true, Ordering::Release);
                false
            } else {
                true
            }
        });
        let mut queued = self.tasks.lock().unwrap();
        if !queued.is_empty() {
            cx.waker().wake_by_ref();
        }
        queued.extend(tasks);
    }

    async fn drive<T>(&self, future: impl Future<Output = T>) -> T {
        let mut future = async_lattice::pin!(future);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            self.tick(cx);
            result
        })
        .await
    }
}

#[test]
fn pipelined_tcp_reorders_two_queries_without_tokio() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    async_io::block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let listener = async_io::Async::new(listener).unwrap();
        let runtime = Arc::new(TestRuntime::default());
        let timeout = Duration::from_secs(5);
        let backend = PipelinedStreamBackend::new(
            PoolConfig::new().max_connections(1).max_in_flight(2),
            AsyncIoTcpProvider::new(crate::upstream::TcpBackendConfig {
                server: address,
                connect_timeout: timeout,
                read_timeout: timeout,
            }),
            timeout,
            timeout,
            "tcp",
            &address.to_string(),
            Arc::clone(&runtime),
        )
        .unwrap();

        let mut first = query();
        first.header.id = 41;
        let mut second = query();
        second.header.id = 42;
        second.questions[0].name = dns_lattice_model::Name::from_ascii("other.example").unwrap();
        let server = async {
            let (socket, _) = bounded(timeout, listener.accept()).await.unwrap();
            let mut socket = Tcp(socket);
            let mut replies = Vec::new();
            for _ in 0..2 {
                let mut prefix = [0; 2];
                socket.read_exact(&mut prefix, timeout).await.unwrap();
                let mut bytes = vec![0; usize::from(u16::from_be_bytes(prefix))];
                socket.read_exact(&mut bytes, timeout).await.unwrap();
                let mut answer = Message::decode(&bytes).unwrap();
                answer.header.qr = true;
                replies.push(crate::upstream::encode_frame(&answer).unwrap());
            }
            for frame in replies.into_iter().rev() {
                socket.write_all(&frame, timeout).await.unwrap();
            }
            // Keep the connection alive until the clients consume answers.
            let mut eof = [0; 1];
            let _ = socket.read_exact(&mut eof, timeout).await;
        };
        let client = async {
            let (a, b) = async_lattice::join!(backend.resolve(&first), backend.resolve(&second));
            assert_eq!(a.unwrap().header.id, 41);
            assert_eq!(b.unwrap().header.id, 42);
            assert_eq!(backend.stats().connections_opened(), 1);
            drop(backend);
        };
        runtime.drive(async_lattice::runtime::join::join(server, client)).await;
        runtime.tick(&mut Context::from_waker(std::task::Waker::noop()));
    });
}
