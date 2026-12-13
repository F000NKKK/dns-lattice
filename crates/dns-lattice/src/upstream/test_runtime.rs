//! Small manually driven scheduler shared by transport integration tests.

use std::{
    future::{Future, poll_fn},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::Context,
    time::Instant,
};

use async_lattice::{
    executor::{BackgroundTask, BoxTask, TaskSpawner},
    runtime::timer::Clock,
};

struct Task {
    future: BoxTask,
    finished: Arc<AtomicBool>,
}

pub(super) struct Handle(Arc<AtomicBool>);

impl BackgroundTask for Handle {
    fn is_finished(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Default)]
pub(super) struct TestRuntime {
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
    pub(super) fn tick(&self, cx: &mut Context<'_>) {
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

    pub(super) async fn drive<T>(&self, future: impl Future<Output = T>) -> T {
        let mut future = async_lattice::pin!(future);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            self.tick(cx);
            result
        })
        .await
    }
}

