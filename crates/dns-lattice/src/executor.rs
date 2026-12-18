//! Executor-independent scheduling interfaces for resolver background work.
//!
//! The crate never starts a runtime or a thread of its own. Every place that
//! needs to run work in the background, wait for a deadline, or wake a waiting
//! task goes through the application-owned `BackgroundExecutor`. The public
//! contracts in this module — `BackgroundExecutor`, `BackgroundTask`,
//! `BoxTask` and `timeout` — mention no runtime crate, so an application
//! may supply an Async Lattice runtime or a custom scheduler
//! without the resolver knowing which one is in use.
//!
//! # Cancellation
//!
//! `BackgroundTask::cancel` requests cooperative cancellation of a spawned
//! task and must be safe to call repeatedly. Dropping a `TaskSet` cancels
//! every task it still owns, so resolver shutdown never leaks background work.

use std::{future::Future, time::Duration};

/// Shared executor, task and timer contracts from Async Lattice.
pub use async_lattice::executor::{BackgroundExecutor, BackgroundTask, BoxTask, TaskSpawner};

/// The resolver accepts an application-selected erased executor; retain its
/// erased handles in the canonical, now generic Async Lattice task set.
pub(crate) type TaskSet = async_lattice::executor::TaskSet<Box<dyn BackgroundTask>>;

#[cfg(test)]
use TimeoutError::Elapsed;
use async_lattice::runtime::timer::TimeoutError;

/// Uses the shared deadline result without wrapping it.
pub(crate) async fn timeout<T>(
    executor: &dyn BackgroundExecutor,
    duration: Duration,
    future: impl Future<Output = T>,
) -> Result<T, TimeoutError> {
    runtime::timer::timeout(executor, duration, future).await
}

/// Compatibility adapter for the legacy Tokio transport.
/// The shared TaskGuard owns cancellation policy; only the backend's actual
/// abort operation belongs here.
#[cfg(feature = "tokio-runtime")]
#[derive(Debug)]
pub(crate) struct TokioTask {
    handle: tokio::task::AbortHandle,
    cancelled: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "tokio-runtime")]
impl TokioTask {
    pub(crate) fn new(handle: tokio::task::AbortHandle) -> Self {
        Self {
            handle,
            cancelled: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[cfg(feature = "tokio-runtime")]
impl BackgroundTask for TokioTask {
    fn is_finished(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Acquire) || self.handle.is_finished()
    }

    fn cancel(&self) {
        self.handle.abort();
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Statically dispatched adapter for the caller's current Tokio scheduler.
#[cfg(feature = "tokio-runtime")]
pub(crate) struct TokioSpawner;

#[cfg(feature = "tokio-runtime")]
impl TaskSpawner for TokioSpawner {
    type Handle = TokioTask;

    fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) -> Self::Handle {
        TokioTask::new(tokio::spawn(task).abort_handle())
    }
}

#[cfg(feature = "tokio-runtime")]
impl async_lattice::runtime::timer::Clock for TokioSpawner {
    fn now(&self) -> std::time::Instant {
        async_lattice::runtime::timer::Clock::now(&legacy_timer::LegacyClock)
    }

    fn sleep_until(&self, deadline: std::time::Instant) -> impl Future<Output = ()> + Send + '_ {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
    }
}

/// Legacy runtime clock adapter. Timeout policy is implemented by Async
/// Lattice; the clock and timer remain in the same Tokio time domain so
/// paused-clock tests and production deadlines agree.
#[cfg(feature = "tokio-runtime")]
pub(crate) mod legacy_timer {
    #[cfg(test)]
    use super::Duration;
    use super::Future;
    #[cfg(test)]
    use super::TimeoutError;
    use async_lattice::runtime::timer::Clock;
    #[cfg(test)]
    use async_lattice::runtime::timer::timeout_at as clock_timeout_at;
    pub(crate) use tokio::time::Instant;

    /// Zero-sized adapter preserving Tokio's virtual time domain.
    pub(crate) struct LegacyClock;

    impl Clock for LegacyClock {
        fn now(&self) -> std::time::Instant {
            Instant::now().into_std()
        }

        fn sleep_until(
            &self,
            deadline: std::time::Instant,
        ) -> impl Future<Output = ()> + Send + '_ {
            tokio::time::sleep_until(Instant::from_std(deadline))
        }
    }

    #[cfg(test)]
    async fn timeout_at<T>(
        deadline: Instant,
        future: impl Future<Output = T>,
    ) -> Result<T, TimeoutError> {
        clock_timeout_at(&LegacyClock, deadline.into_std(), future).await
    }

    #[cfg(test)]
    async fn timeout<T>(
        duration: Duration,
        future: impl Future<Output = T>,
    ) -> Result<T, TimeoutError> {
        let deadline = Instant::now()
            .checked_add(duration)
            .ok_or(TimeoutError::Elapsed)?;
        timeout_at(deadline, future).await
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test(start_paused = true)]
        async fn expired_deadline_rejects_ready_operation() {
            assert_eq!(
                timeout_at(Instant::now(), std::future::ready(7)).await,
                Err(TimeoutError::Elapsed)
            );
        }

        #[tokio::test(start_paused = true)]
        async fn virtual_clock_drives_shared_timeout() {
            let start = Instant::now();
            let result = timeout(Duration::from_secs(5), std::future::pending::<()>()).await;
            assert_eq!(result, Err(TimeoutError::Elapsed));
            assert_eq!(start.elapsed(), Duration::from_secs(5));
        }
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
