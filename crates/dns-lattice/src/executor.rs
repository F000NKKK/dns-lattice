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

use std::{future::Future, time::Duration};

/// Shared executor, task and timer contracts from Async Lattice.
pub(crate) use async_lattice::executor::TaskSet;
pub use async_lattice::executor::{BackgroundExecutor, BackgroundTask, BoxTask};

#[cfg(test)]
use std::task::Poll;

#[cfg(test)]
use TimeoutError::Elapsed;
use async_lattice::runtime::timer::TimeoutError;

/// Adapts the shared timeout result to the resolver's internal Result contract.
pub(crate) async fn timeout<T>(
    executor: &dyn BackgroundExecutor,
    duration: Duration,
    future: impl Future<Output = T>,
) -> Result<T, TimeoutError> {
    runtime::timer::timeout(executor, duration, future)
        .await
        .into_result()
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
