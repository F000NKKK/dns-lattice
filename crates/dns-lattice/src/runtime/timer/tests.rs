//! Deterministic, non-Tokio tests for the deadline helpers.
//!
//! A controllable executor records each requested sleep duration and fires the
//! timer on demand, so no test waits on wall-clock time. The futures are driven
//! by manual polling (with a counting waker) or by `async-io::block_on`; neither
//! depends on Tokio.

use super::*;
use crate::executor::{BackgroundExecutor, BackgroundTask, BoxTask};
use event_listener::Event;
use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

/// One armed timer: a flag plus the event that wakes waiters.
struct Timer {
    fired: Arc<AtomicBool>,
    wake: Arc<Event>,
}

/// A finished placeholder task, so `spawn` honours the trait contract without
/// starting any work.
struct FinishedTask;

impl BackgroundTask for FinishedTask {
    fn is_finished(&self) -> bool {
        true
    }
    fn cancel(&self) {}
}

/// Records requested durations and fires timers on demand.
#[derive(Default)]
struct FakeExecutor {
    requested: Mutex<Vec<Duration>>,
    timers: Mutex<Vec<Timer>>,
    /// Counts how many timer futures have actually been dropped, so a test can
    /// prove the resource was released rather than merely abandoned.
    drops: Arc<AtomicUsize>,
}

/// Increments the drop counter when the enclosing timer future is dropped.
struct DropCounter(Arc<AtomicUsize>);

impl Drop for DropCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl FakeExecutor {
    fn requested(&self) -> Vec<Duration> {
        self.requested.lock().unwrap().clone()
    }

    /// Number of timer futures dropped so far.
    fn drops(&self) -> usize {
        self.drops.load(Ordering::SeqCst)
    }

    /// Fires every outstanding timer and returns how many were fired.
    fn fire_all(&self) -> usize {
        let timers: Vec<Timer> = std::mem::take(&mut *self.timers.lock().unwrap());
        let count = timers.len();
        for timer in timers {
            timer.fired.store(true, Ordering::Release);
            timer.wake.notify(usize::MAX);
        }
        count
    }
}

impl BackgroundExecutor for FakeExecutor {
    fn spawn(&self, _task: BoxTask) -> Box<dyn BackgroundTask> {
        Box::new(FinishedTask)
    }

    fn sleep(&self, duration: Duration) -> BoxTask {
        let fired = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Event::new());
        self.requested.lock().unwrap().push(duration);
        self.timers.lock().unwrap().push(Timer {
            fired: Arc::clone(&fired),
            wake: Arc::clone(&wake),
        });
        // Construct the guard *before* the async block so that dropping the
        // future (even if never polled) drops an already-built guard.
        let guard = DropCounter(Arc::clone(&self.drops));
        Box::pin(async move {
            let _guard = guard;
            std::future::poll_fn(move |cx| {
                if fired.load(Ordering::Acquire) {
                    return Poll::Ready(());
                }
                let listener = wake.listen();
                std::pin::pin!(listener).poll(cx)
            })
            .await
        })
    }
}

/// A waker that counts wake-ups.
#[derive(Default)]
struct CountWaker(AtomicUsize);

impl Wake for CountWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Waker, Arc<CountWaker>) {
    let inner = Arc::new(CountWaker::default());
    (Waker::from(Arc::clone(&inner)), inner)
}

#[test]
fn sleep_requests_duration_and_stays_pending_until_fired() {
    let executor = FakeExecutor::default();
    let mut sleep = Sleep::new(&executor, Duration::from_secs(5));
    assert_eq!(executor.requested(), vec![Duration::from_secs(5)]);

    let (waker, _count) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(sleep.poll_elapsed(&mut cx).is_pending());

    assert_eq!(executor.fire_all(), 1);
    assert!(sleep.poll_elapsed(&mut cx).is_ready());
    // Idempotent: a completed timer stays completed.
    assert!(sleep.poll_elapsed(&mut cx).is_ready());
}

#[test]
fn timeout_returns_value_when_future_wins() {
    let executor = FakeExecutor::default();
    let result = async_io::block_on(timeout(&executor, Duration::ZERO, async { 7u8 }));
    assert_eq!(result, TimeoutResult::Value(7));
    // The timer was requested exactly once.
    assert_eq!(executor.requested().len(), 1);
}

#[test]
fn timeout_elapsed_when_timer_wins() {
    let executor = FakeExecutor::default();
    let mut fut = Box::pin(timeout(
        &executor,
        Duration::from_millis(1),
        std::future::pending::<()>(),
    ));
    let (waker, _count) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());

    // Fire the timer; the next poll observes the deadline.
    assert_eq!(executor.fire_all(), 1);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(TimeoutResult::Elapsed) => {}
        other => panic!("expected deadline, got {other:?}"),
    }
}

#[test]
fn user_future_dropped_on_deadline() {
    struct DropSignal(Arc<AtomicBool>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let executor = FakeExecutor::default();
    let dropped = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&dropped);
    let fut = async move {
        let _guard = DropSignal(signal);
        std::future::pending::<()>().await;
        "never"
    };
    let mut fut = Box::pin(timeout(&executor, Duration::from_millis(1), fut));
    let (waker, _count) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert!(!dropped.load(Ordering::Acquire));

    executor.fire_all();
    assert!(matches!(
        fut.as_mut().poll(&mut cx),
        Poll::Ready(TimeoutResult::Elapsed)
    ));
    assert!(
        dropped.load(Ordering::Acquire),
        "user future dropped once the deadline wins"
    );
}

#[test]
fn timer_dropped_when_future_wins() {
    // When the user future is immediately ready, the timeout completes on the
    // first poll and the timer future is dropped as `timeout` returns. The
    // recorded timer drop proves the resource was actually released, not merely
    // left armed in the registry.
    let executor = FakeExecutor::default();
    let mut fut = Box::pin(timeout(&executor, Duration::from_secs(60), async { 1u8 }));
    let (waker, _count) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert_eq!(
        executor.drops(),
        0,
        "timer future is alive before the losing side is dropped"
    );
    assert!(matches!(
        fut.as_mut().poll(&mut cx),
        Poll::Ready(TimeoutResult::Value(1))
    ));
    assert_eq!(executor.requested().len(), 1);
    // Drop the completed timeout so its captured state (including any timer
    // future) is released.
    drop(fut);
    assert_eq!(
        executor.drops(),
        1,
        "timer future released when the user future wins"
    );
}

#[test]
fn user_future_dropped_on_deadline_is_observed() {
    // Complement of the above: when the deadline wins, the *user* future is
    // dropped, and the timer future has already completed (dropped on return).
    struct DropSignal(Arc<AtomicBool>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let executor = FakeExecutor::default();
    let dropped = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&dropped);
    let fut = async move {
        let _guard = DropSignal(signal);
        std::future::pending::<()>().await;
        "never"
    };
    let mut fut = Box::pin(timeout(&executor, Duration::from_millis(1), fut));
    let (waker, _count) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert!(!dropped.load(Ordering::Acquire));

    executor.fire_all();
    assert!(matches!(
        fut.as_mut().poll(&mut cx),
        Poll::Ready(TimeoutResult::Elapsed)
    ));
    assert!(dropped.load(Ordering::Acquire), "user future dropped");
    // The timer future has already resolved; drop the finished timeout to
    // release its captured state and observe the timer drop.
    drop(fut);
    assert_eq!(executor.drops(), 1);
}

#[test]
fn zero_duration_prefers_ready_future() {
    let executor = FakeExecutor::default();
    let result = async_io::block_on(timeout(&executor, Duration::ZERO, async { "ready" }));
    assert_eq!(result, TimeoutResult::Value("ready"));
}

#[test]
fn result_helpers() {
    let value: TimeoutResult<u8> = TimeoutResult::Value(3);
    assert_eq!(value.clone().ok(), Some(3));
    assert_eq!(value.into_result(), Ok(3));

    let elapsed: TimeoutResult<u8> = TimeoutResult::Elapsed;
    assert_eq!(elapsed.clone().ok(), None);
    assert_eq!(elapsed.into_result(), Err(TimeoutError::Elapsed));
}

#[test]
fn sleep_awaitable_as_future() {
    let executor = FakeExecutor::default();
    let mut sleep = Box::pin(Sleep::new(&executor, Duration::from_millis(1)));
    let (waker, _count) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(Future::poll(sleep.as_mut(), &mut cx).is_pending());
    executor.fire_all();
    assert!(Future::poll(sleep.as_mut(), &mut cx).is_ready());
}
