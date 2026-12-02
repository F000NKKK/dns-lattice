//! Executor-independent scheduling interfaces for resolver background work.
//!
//! The crate never starts a runtime or a thread of its own. Every place that
//! needs to run work in the background, wait for a deadline, or wake a waiting
//! task goes through the application-owned `BackgroundExecutor`. The public
//! contracts in this module — `BackgroundExecutor`, `BackgroundTask`,
//! `BoxTask` and `timeout` — mention no runtime crate, so an application
//! may supply a Tokio, `async-io`, `futures::executor` or custom scheduler
//! without the resolver knowing which one is in use.
//!
//! # Cancellation
//!
//! `BackgroundTask::cancel` requests cooperative cancellation of a spawned
//! task and must be safe to call repeatedly. Dropping a `TaskSet` cancels
//! every task it still owns, so resolver shutdown never leaks background work.

use std::{future::Future, pin::Pin, task::Poll, time::Duration};

/// A sendable background task or delay.
pub type BoxTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Handle for a scheduled task owned by the resolver.
pub trait BackgroundTask: Send {
    /// Whether the task has completed or been cancelled.
    fn is_finished(&self) -> bool;
    /// Requests cancellation and eventual drop of the task future, including
    /// when it is pending. Must be nonblocking and safe to call repeatedly.
    fn cancel(&self);
}

/// Application-provided task scheduling and timer operations.
///
/// `spawn` must schedule work independently, without synchronously polling it
/// or invoking resolver callbacks before returning. The returned handle must
/// remain valid until completion or cancellation. `sleep` must complete no
/// earlier than its requested duration. The application owns the executor.
///
/// The trait deliberately exposes no runtime-specific types: an adapter for a
/// particular scheduler implements it in the application, keeping this crate
/// free of any single runtime dependency.
pub trait BackgroundExecutor: Send + Sync {
    /// Schedules a sendable task and returns its cancellation handle.
    fn spawn(&self, task: BoxTask) -> Box<dyn BackgroundTask>;
    /// Creates a timer future.
    fn sleep(&self, duration: Duration) -> BoxTask;
}

/// Owned background tasks. Dropping the resolver cancels outstanding work.
#[derive(Default)]
pub(crate) struct TaskSet(Vec<Box<dyn BackgroundTask>>);

impl TaskSet {
    pub(crate) fn prune(&mut self) {
        self.0.retain(|task| !task.is_finished());
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn spawn(&mut self, executor: &dyn BackgroundExecutor, task: BoxTask) {
        self.0.push(executor.spawn(task));
    }
}
impl Drop for TaskSet {
    fn drop(&mut self) {
        for task in &self.0 {
            task.cancel();
        }
    }
}

/// The deadline elapsed before the raced future completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Elapsed;

/// Races `future` against the policy executor's timer.
///
/// Returns `Ok(value)` when `future` completes first and `Err(Elapsed)` when
/// `duration` elapses first. The user future is polled before the timer on
/// every wake-up, so a future that is already ready always wins even with a
/// zero duration. Either way the losing side is dropped when this function
/// returns, so the timer resource is released when the user future wins and
/// the user future is dropped (and its resources released) when the deadline
/// wins.
///
/// This is the crate-internal counterpart of the public `runtime::timer::timeout`
/// helper.
pub(crate) async fn timeout<T>(
    executor: &dyn BackgroundExecutor,
    duration: Duration,
    future: impl Future<Output = T>,
) -> Result<T, Elapsed> {
    let mut future = std::pin::pin!(future);
    let mut timer = runtime::timer::Sleep::new(executor, duration);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        if timer.poll_elapsed(cx).is_ready() {
            return Poll::Ready(Err(Elapsed));
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;
    use std::sync::Arc;
    struct TokioTask(tokio::task::JoinHandle<()>);
    impl BackgroundTask for TokioTask {
        fn is_finished(&self) -> bool {
            self.0.is_finished()
        }
        fn cancel(&self) {
            self.0.abort();
        }
    }
    struct TokioExecutor(tokio::runtime::Handle);
    impl BackgroundExecutor for TokioExecutor {
        fn spawn(&self, task: BoxTask) -> Box<dyn BackgroundTask> {
            Box::new(TokioTask(self.0.spawn(task)))
        }
        fn sleep(&self, duration: Duration) -> BoxTask {
            Box::pin(tokio::time::sleep(duration))
        }
    }
    pub(crate) fn current() -> Option<Arc<dyn BackgroundExecutor>> {
        tokio::runtime::Handle::try_current()
            .ok()
            .map(|handle| Arc::new(TokioExecutor(handle)) as Arc<dyn BackgroundExecutor>)
    }
}

#[cfg(test)]
mod tests;

/// Runtime-neutral admission and deadline primitives.
///
/// Declared as a submodule of `executor` so the runtime contract owns its
/// supporting primitives without adding a new crate-root module. The public
/// path is `dns_lattice::executor::runtime`.
#[path = "runtime/mod.rs"]
pub mod runtime;
