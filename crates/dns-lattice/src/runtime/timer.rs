//! Runtime-neutral deadline helpers built on the executor's timer.
//!
//! [`Sleep`] wraps a timer future supplied by the application's
//! [`BackgroundExecutor`], and [`timeout`] races any future against it. Neither
//! types nor functions here reference a scheduler crate: the only source of
//! time is [`BackgroundExecutor::sleep`], so the same code runs under Tokio,
//! `async-io`, `futures::executor` or a deterministic test clock.
//!
//! # Determinism
//!
//! Tests should not rely on wall-clock timing. Supply an executor whose
//! [`BackgroundExecutor::sleep`] resolves from a controllable clock, then read
//! the requested durations to drive the deadline. The [`timeout`] helper polls
//! the user future before the timer on every wake-up, so a future that is
//! already ready wins even when the deadline is zero.

use std::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use crate::executor::{BackgroundExecutor, BoxTask};

/// A single-shot deadline backed by the executor's timer.
///
/// The timer future is created lazily by [`Sleep::new`] and never re-armed;
/// once it has completed, polling it again returns [`Poll::Ready`]
/// immediately. Dropping the `Sleep` drops the underlying timer, releasing any
/// timer resource the executor reserved for it.
pub struct Sleep {
    timer: BoxTask,
    /// Set once the timer has completed; prevents resuming a finished future.
    done: bool,
}

impl Sleep {
    /// Creates a deadline `duration` from now using `executor`'s timer.
    ///
    /// The timer future is created eagerly by calling
    /// [`BackgroundExecutor::sleep`] at construction, so the deadline is
    /// measured from `Sleep::new` (not from the first poll) for adapters whose
    /// timer starts when created, such as `async_io::Timer::after`. The
    /// executor contract only guarantees that the timer resolves no earlier
    /// than the requested duration; it does not require the countdown to begin
    /// at first poll, so callers must treat the deadline as starting here.
    pub fn new(executor: &dyn BackgroundExecutor, duration: Duration) -> Self {
        Self {
            timer: executor.sleep(duration),
            done: false,
        }
    }

    /// Polls the underlying timer to completion.
    ///
    /// Safe to call repeatedly: once completed, the elapsed state is latched
    /// and the finished future is never resumed.
    pub fn poll_elapsed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.done {
            return Poll::Ready(());
        }
        match self.timer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.done = true;
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Awaits the deadline.
    pub async fn wait(mut self) {
        std::future::poll_fn(|cx| self.poll_elapsed(cx)).await
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // `Sleep` is `Unpin`: the field is a boxed future. Allow the caller to
        // poll it directly as a future for `select`-style composition.
        self.get_mut().poll_elapsed(cx)
    }
}

/// Why a [`timeout`] future returned without a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutError {
    /// The deadline elapsed before the user future completed.
    Elapsed,
}

impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TimeoutError::Elapsed => f.write_str("deadline elapsed"),
        }
    }
}

impl std::error::Error for TimeoutError {}

/// The outcome of racing a user future against a deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeoutResult<T> {
    /// The user future completed before the deadline.
    Value(T),
    /// The deadline elapsed first.
    Elapsed,
}

impl<T> TimeoutResult<T> {
    /// Returns the value if the future completed before the deadline.
    pub fn ok(self) -> Option<T> {
        match self {
            TimeoutResult::Value(value) => Some(value),
            TimeoutResult::Elapsed => None,
        }
    }

    /// Converts the outcome into a `Result`, mapping the deadline to
    /// [`TimeoutError::Elapsed`].
    pub fn into_result(self) -> Result<T, TimeoutError> {
        match self {
            TimeoutResult::Value(value) => Ok(value),
            TimeoutResult::Elapsed => Err(TimeoutError::Elapsed),
        }
    }
}

/// Races `future` against a deadline built from `executor`'s timer.
///
/// Returns [`TimeoutResult::Value`] when `future` completes first and
/// [`TimeoutResult::Elapsed`] when `duration` elapses first. The user future is
/// polled before the timer on every wake-up, so an already-ready future wins
/// even with a zero duration.
///
/// # Resource lifetimes
///
/// - When the user future wins, the [`Sleep`] timer is dropped as this
///   function returns, releasing the executor's timer resource.
/// - When the deadline wins, the user future is dropped, releasing whatever it
///   holds (admits, sockets, in-flight slots).
///
/// The returned future is cancel-safe: dropping it drops both sides.
pub async fn timeout<T>(
    executor: &dyn BackgroundExecutor,
    duration: Duration,
    future: impl Future<Output = T>,
) -> TimeoutResult<T> {
    timeout_with_timer(executor.sleep(duration), future).await
}

/// Races an operation with a timer already supplied by an I/O provider.
pub(crate) async fn timeout_with_timer<T>(
    timer: BoxTask,
    future: impl Future<Output = T>,
) -> TimeoutResult<T> {
    let mut future = std::pin::pin!(future);
    let mut sleep = Sleep { timer, done: false };
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(TimeoutResult::Value(value));
        }
        if sleep.poll_elapsed(cx).is_ready() {
            return Poll::Ready(TimeoutResult::Elapsed);
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
#[path = "timer/tests.rs"]
mod tests;
