//! Bound ordinary unit tests with the same native runtime as DNS composition.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use async_lattice::native::Runtime;

pub(crate) fn run<T>(future: impl Future<Output = T>) -> T {
    drive(&mut Runtime::new().unwrap(), future)
}

pub(crate) fn drive<T>(runtime: &mut Runtime, future: impl Future<Output = T>) -> T {
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), future)
        .unwrap()
}

pub(crate) fn run_with<T, F: Future<Output = T>>(
    test: impl FnOnce(async_lattice::native::RuntimeHandle) -> F,
) -> T {
    let mut runtime = Runtime::new().unwrap();
    let future = test(runtime.handle());
    drive(&mut runtime, future)
}

/// Spawns on the native scheduler but only expires timers when the test
/// advances time. Cache ageing deliberately uses a separate clock.
#[derive(Clone)]
pub(crate) struct ManualExecutor {
    native: async_lattice::native::RuntimeHandle,
    time: std::sync::Arc<ManualTime>,
}

#[derive(Default)]
struct ManualTime {
    elapsed: std::sync::Mutex<Duration>,
    change: async_lattice::runtime::signal::ChangeSignal,
}

impl ManualExecutor {
    pub(crate) fn new(native: async_lattice::native::RuntimeHandle) -> Self {
        Self {
            native,
            time: Default::default(),
        }
    }

    pub(crate) fn advance(&self, duration: Duration) {
        *self.time.elapsed.lock().unwrap() += duration;
        self.time.change.notify();
    }
}

impl async_lattice::executor::BackgroundExecutor for ManualExecutor {
    fn spawn(
        &self,
        task: async_lattice::executor::BoxTask,
    ) -> Box<dyn async_lattice::executor::BackgroundTask> {
        self.native.spawn(task)
    }

    fn sleep(&self, duration: Duration) -> async_lattice::executor::BoxTask {
        let time = self.time.clone();
        let deadline = *time.elapsed.lock().unwrap() + duration;
        Box::pin(async move {
            loop {
                let changed = time.change.listen();
                if *time.elapsed.lock().unwrap() >= deadline {
                    return;
                }
                changed.wait().await;
            }
        })
    }
}
