//! Bound ordinary unit tests with the same native runtime as DNS composition.

use std::{
    future::{Future, poll_fn},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::{Duration, Instant},
};

use async_lattice::executor::{BackgroundExecutor, BackgroundTask, BoxTask, TaskSpawner};
use async_lattice::native::{Runtime, RuntimeHandle};
use async_lattice::runtime::{
    scheduler::TaskHandle,
    semaphore::{OwnedPermit, Semaphore as NativeSemaphore},
    signal::ChangeSignal,
    timer::Clock,
};

pub(crate) fn run<T>(future: impl Future<Output = T>) -> T {
    drive(&mut Runtime::new().unwrap(), future)
}

pub(crate) fn drive<T>(runtime: &mut Runtime, future: impl Future<Output = T>) -> T {
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), future)
        .unwrap()
}

pub(crate) fn run_with<T, F: Future<Output = T>>(test: impl FnOnce(RuntimeHandle) -> F) -> T {
    let mut runtime = Runtime::new().unwrap();
    let future = test(runtime.handle());
    drive(&mut runtime, future)
}

/// Spawns on the native scheduler but only expires timers when the test
/// advances time. Cache ageing deliberately uses a separate clock.
#[derive(Clone)]
pub(crate) struct ManualExecutor {
    native: RuntimeHandle,
    time: Arc<ManualTime>,
    tasks: Arc<AtomicUsize>,
}

struct ManualTime {
    now: Mutex<Instant>,
    change: ChangeSignal,
}

impl ManualExecutor {
    pub(crate) fn new(native: RuntimeHandle) -> Self {
        Self {
            native,
            time: Arc::new(ManualTime {
                now: Mutex::new(Instant::now()),
                change: ChangeSignal::new(),
            }),
            tasks: Default::default(),
        }
    }

    pub(crate) fn advance(&self, duration: Duration) {
        *self.time.now.lock().unwrap() += duration;
        self.time.change.notify();
    }
}

impl ManualExecutor {
    pub(crate) fn task_count(&self) -> usize {
        self.tasks.load(Ordering::SeqCst)
    }
}

struct CountedTask(Arc<AtomicUsize>);

impl Drop for CountedTask {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl TaskSpawner for ManualExecutor {
    type Handle = TaskHandle;

    fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) -> TaskHandle {
        self.tasks.fetch_add(1, Ordering::SeqCst);
        let count = CountedTask(self.tasks.clone());
        self.native.spawn_task(async move {
            let _count = count;
            task.await;
        })
    }
}

impl Clock for ManualExecutor {
    fn now(&self) -> Instant {
        *self.time.now.lock().unwrap()
    }

    fn sleep_until(&self, deadline: Instant) -> impl Future<Output = ()> + Send + '_ {
        wait_until(self.time.clone(), deadline)
    }
}

async fn wait_until(time: Arc<ManualTime>, deadline: Instant) {
    loop {
        let changed = time.change.listen();
        if *time.now.lock().unwrap() >= deadline {
            return;
        }
        changed.wait().await;
    }
}

impl BackgroundExecutor for ManualExecutor {
    fn spawn(&self, task: BoxTask) -> Box<dyn BackgroundTask> {
        Box::new(self.spawn_task(task))
    }

    fn sleep(&self, duration: Duration) -> BoxTask {
        Box::pin(wait_until(self.time.clone(), self.now() + duration))
    }
}

/// Gives ready tasks one turn on the native scheduler, without moving time.
pub(crate) async fn turn() {
    let mut yielded = false;
    poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

// Hold all unavailable permits, and keep consumed ones until a test
// releases them. This models one-shot backend completions on Async Lattice.
pub(crate) struct PermitGate {
    permits: Arc<NativeSemaphore>,
    held: Mutex<Vec<OwnedPermit>>,
}

impl PermitGate {
    pub(crate) fn new(available: usize) -> Self {
        const CAPACITY: usize = 8;
        assert!(available <= CAPACITY);
        let permits = NativeSemaphore::new(CAPACITY);
        let held = (available..CAPACITY)
            .map(|_| permits.try_acquire_owned().unwrap())
            .collect();
        Self {
            permits,
            held: Mutex::new(held),
        }
    }

    pub(crate) async fn consume(&self) {
        let permit = self
            .permits
            .acquire_owned()
            .await
            .expect("test gate stays open");
        self.held.lock().unwrap().push(permit);
    }

    pub(crate) fn add_permits(&self, count: usize) {
        for _ in 0..count {
            let permit = self.held.lock().unwrap().pop().expect("a held test permit");
            drop(permit); // The next task is woken outside the test mutex.
        }
    }
}
