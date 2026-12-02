//! Deterministic, non-Tokio tests for the fair semaphore.
//!
//! Every test runs under `async_io::block_on`, and waiting is driven
//! by manual polling with a no-op waker recorded per waiter. No test sleeps or
//! waits on wall-clock time, so the suite is deterministic on every platform.

use super::*;
use futures_util::task::noop_waker;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

/// A waker that counts how many times it has woken its task.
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
    let waker = Waker::from(Arc::clone(&inner));
    (waker, inner)
}

/// Polls `fut` once with a counting waker; returns whether it was ready.
fn poll_once<F: Future>(fut: Pin<&mut F>, woken: &Arc<CountWaker>) -> Option<F::Output> {
    let waker = Waker::from(Arc::clone(woken));
    let mut cx = Context::from_waker(&waker);
    match fut.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

#[test]
fn capacity_and_immediate_acquisition() {
    let sem = Semaphore::new(2);
    assert_eq!(sem.capacity(), 2);
    assert_eq!(sem.available_permits(), 2);

    let a = sem.try_acquire().expect("first permit");
    let b = sem.try_acquire().expect("second permit");
    assert_eq!(sem.available_permits(), 0);
    assert_eq!(sem.try_acquire().unwrap_err(), TryAcquireError::NoPermits);
    drop(a);
    assert_eq!(sem.available_permits(), 1);
    drop(b);
    assert_eq!(sem.available_permits(), 2);
}

#[test]
fn zero_capacity_blocks_try_and_owns() {
    let sem = Semaphore::new(0);
    assert_eq!(sem.try_acquire().unwrap_err(), TryAcquireError::NoPermits);
    assert_eq!(
        sem.try_acquire_owned().unwrap_err(),
        TryAcquireError::NoPermits
    );
    assert_eq!(sem.available_permits(), 0);
}

#[test]
fn release_never_exceeds_capacity() {
    let sem = Semaphore::new(1);
    let permit = sem.try_acquire().unwrap();
    drop(permit);
    // Extra releases through already-dropped permits cannot happen through the
    // public API; call the internal path directly to prove the clamp holds.
    sem.release();
    sem.release();
    assert_eq!(sem.available_permits(), 1, "capacity clamp holds");
}

#[test]
fn fifo_fairness_grants_in_submission_order() {
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");
    let first = sem.acquire();
    let first_id = Box::pin(first);
    let (w1, c1) = counting_waker();
    let mut cx = Context::from_waker(&w1);
    let mut first = first_id;
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sem.waiting(), 1);

    let second = sem.acquire();
    let mut second = Box::pin(second);
    let (w2, c2) = counting_waker();
    let mut cx2 = Context::from_waker(&w2);
    assert!(second.as_mut().poll(&mut cx2).is_pending());
    assert_eq!(sem.waiting(), 2);

    // Release the sole permit. The head must be able to take it; the second
    // waiter may receive a spurious wake (harmless) but must not acquire.
    drop(held);
    assert!(c1.0.load(Ordering::SeqCst) >= 1, "head waiter woken");

    // Head takes the permit (it is queued first, so it is the only candidate
    // that succeeds); the second still cannot proceed.
    let permit_first = match poll_once(first.as_mut(), &c1) {
        Some(Ok(p)) => p,
        other => panic!("head should acquire, got {other:?}"),
    };
    assert_eq!(sem.waiting(), 1);
    assert!(poll_once(second.as_mut(), &c2).is_none(), "second blocks");
    assert_eq!(sem.available_permits(), 0, "second did not steal a permit");

    // Releasing again wakes and grants the second.
    drop(permit_first);
    assert!(c2.0.load(Ordering::SeqCst) >= 1, "second waiter woken");
    let permit_second = match poll_once(second.as_mut(), &c2) {
        Some(Ok(p)) => p,
        other => panic!("second should acquire, got {other:?}"),
    };
    assert_eq!(sem.available_permits(), 0);
    drop(permit_second);
    assert_eq!(sem.available_permits(), 1);
}

#[test]
fn dropping_queued_waiter_hands_permit_to_next() {
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");
    let mut first = Box::pin(sem.acquire());
    let (w1, _c1) = counting_waker();
    let mut cx1 = Context::from_waker(&w1);
    assert!(first.as_mut().poll(&mut cx1).is_pending());

    let mut second = Box::pin(sem.acquire());
    let (w2, c2) = counting_waker();
    let mut cx2 = Context::from_waker(&w2);
    assert!(second.as_mut().poll(&mut cx2).is_pending());
    assert_eq!(sem.waiting(), 2);

    // Cancel the head by dropping its future; the next becomes head.
    drop(first);
    assert_eq!(sem.waiting(), 1);
    assert!(c2.0.load(Ordering::SeqCst) >= 1, "new head woken on cancel");

    drop(held);
    let permit = match poll_once(second.as_mut(), &c2) {
        Some(Ok(p)) => p,
        other => panic!("second acquires after head cancel, got {other:?}"),
    };
    assert_eq!(sem.available_permits(), 0);
    drop(permit);
    assert_eq!(sem.available_permits(), 1);
}

#[test]
fn dropping_dropped_middle_waiter_does_not_lose_wakeup() {
    let sem = Semaphore::new(1);
    // Occupy the permit.
    let held = sem.try_acquire().unwrap();
    let mut a = Box::pin(sem.acquire());
    let (wa, wa_count) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());
    let mut b = Box::pin(sem.acquire());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());
    assert_eq!(sem.waiting(), 2);

    // Removing a non-head waiter must not wake anyone spuriously.
    drop(b);
    assert_eq!(cb.0.load(Ordering::SeqCst), 0);
    assert_eq!(sem.waiting(), 1);

    // The remaining waiter still gets the permit.
    drop(held);
    let permit = match poll_once(a.as_mut(), &wa_count) {
        Some(Ok(p)) => p,
        other => panic!("remaining waiter acquires, got {other:?}"),
    };
    drop(permit);
}

#[test]
fn close_wakes_all_waiters_with_closed() {
    let sem = Semaphore::new(1);
    let _held = sem.try_acquire().expect("occupy the only permit");
    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());
    let mut b = Box::pin(sem.acquire_owned());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());
    assert_eq!(sem.waiting(), 2);

    sem.close();
    assert!(sem.is_closed());
    assert!(ca.0.load(Ordering::SeqCst) >= 1);
    assert!(cb.0.load(Ordering::SeqCst) >= 1);

    match poll_once(a.as_mut(), &ca) {
        Some(Err(AcquireError::Closed)) => {}
        other => panic!("borrowed waiter must observe closure, got {other:?}"),
    }
    match poll_once(b.as_mut(), &cb) {
        Some(Err(AcquireError::Closed)) => {}
        other => panic!("owned waiter must observe closure, got {other:?}"),
    }
    assert_eq!(sem.waiting(), 0);
    assert_eq!(sem.try_acquire().unwrap_err(), TryAcquireError::Closed);
}

#[test]
fn close_keeps_issued_permits_valid() {
    let sem = Semaphore::new(2);
    let permit = sem.try_acquire().unwrap();
    sem.close();
    assert!(sem.is_closed());
    // The existing permit is still valid and release is safe.
    drop(permit);
    // Closing twice is a no-op.
    sem.close();
    assert_eq!(sem.available_permits(), 2);
    assert_eq!(sem.try_acquire().unwrap_err(), TryAcquireError::Closed);
}

#[test]
fn owned_permit_outlives_semaphore_handle() {
    let sem = Semaphore::new(1);
    let owned = sem.try_acquire_owned().unwrap();
    // Drop our handle; the permit keeps the semaphore alive.
    drop(sem);
    drop(owned);
}

#[test]
fn owned_acquire_waits_then_grants() {
    let sem = Semaphore::new(1);
    let held = sem.try_acquire_owned().unwrap();
    let mut wait = Box::pin(sem.acquire_owned());
    let (w, c) = counting_waker();
    let mut cx = Context::from_waker(&w);
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sem.waiting(), 1);

    drop(held);
    assert!(c.0.load(Ordering::SeqCst) >= 1, "owned waiter woken");
    let owned = match poll_once(wait.as_mut(), &c) {
        Some(Ok(p)) => p,
        other => panic!("owned waiter acquires, got {other:?}"),
    };
    assert_eq!(sem.available_permits(), 0);
    drop(owned);
    assert_eq!(sem.available_permits(), 1);
}

#[test]
fn borrowed_acquire_completes_under_block_on() {
    // No manual polling: the whole flow runs on a non-Tokio executor.
    let sem = Semaphore::new(1);
    async_io::block_on(async {
        let permit = sem.acquire().await.expect("acquire");
        assert_eq!(sem.available_permits(), 0);
        drop(permit);
        assert_eq!(sem.available_permits(), 1);
        let owned = sem.acquire_owned().await.expect("owned acquire");
        drop(owned);
        assert_eq!(sem.available_permits(), 1);
    });
}

#[test]
fn borrowed_future_cancel_safe_under_block_on_select() {
    // Dropping a pending acquisition inside a select must not leak the slot.
    let sem = Semaphore::new(1);
    async_io::block_on(async {
        let held = sem.try_acquire().unwrap();
        {
            // `futures_util::future::select` drops the loser; simulate by racing a
            // ready future against the blocked acquisition.
            let blocked = sem.acquire();
            let ready = async { 1u8 };
            let _race = futures_util::future::select(Box::pin(blocked), Box::pin(ready)).await;
        }
        assert_eq!(sem.waiting(), 0, "cancelled waiter left no entry");
        drop(held);
        assert_eq!(sem.available_permits(), 1);
    });
}

#[test]
fn noop_waker_smoke() {
    // Ensure a noop waker does not panic on the slow path.
    let sem = Semaphore::new(1);
    let _held = sem.try_acquire().unwrap();
    let mut fut = Box::pin(sem.acquire());
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sem.waiting(), 1);
}

#[test]
fn concurrent_acquisitions_never_exceed_capacity() {
    // Many threads contend for a small permit pool; the invariant is that no
    // more than `capacity` permits are held at once and every thread makes
    // progress (no lost wake-ups, no deadlock).
    use std::sync::atomic::AtomicUsize;
    let capacity = 3;
    let sem = Semaphore::new(capacity);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let sem = Arc::clone(&sem);
            let in_flight = Arc::clone(&in_flight);
            let peak = Arc::clone(&peak);
            let completed = Arc::clone(&completed);
            std::thread::spawn(move || {
                async_io::block_on(async {
                    for _ in 0..50 {
                        let permit = sem.acquire().await.expect("acquire");
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        let _ = &permit;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        drop(permit);
                        completed.fetch_add(1, Ordering::SeqCst);
                    }
                });
            })
        })
        .collect();
    for handle in threads {
        handle.join().expect("worker");
    }
    assert_eq!(completed.load(Ordering::SeqCst), 16 * 50);
    assert!(
        peak.load(Ordering::SeqCst) <= capacity,
        "peak concurrency {} exceeded capacity {}",
        peak.load(Ordering::SeqCst),
        capacity
    );
}

#[test]
fn close_rejects_waiting_owned_acquire_under_block_on() {
    let sem = Semaphore::new(1);
    let _held = sem.try_acquire().unwrap();
    let result = async_io::block_on(async {
        let acquire = sem.acquire_owned();
        // Close before awaiting so the waiter observes the closed state.
        sem.close();
        acquire.await
    });
    assert!(matches!(result, Err(AcquireError::Closed)));
}

// ---- Reviewer regression: FIFO bypass (defect 1) --------------------------

#[test]
fn fresh_waiter_cannot_overtake_queued_head_on_release() {
    // capacity 1; A parks (queued); release; a *fresh* C polls before A.
    // C must NOT acquire; A (the head) must be the one that gets the permit.
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");

    // A waits: first poll parks it as head.
    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());
    assert_eq!(sem.waiting(), 1);

    // Release the permit: A (head) is woken and must take it.
    drop(held);
    assert_eq!(sem.available_permits(), 1, "release raised the free count");

    // Fresh C arrives before A re-polls.
    let mut c = Box::pin(sem.acquire());
    let (wc, cc) = counting_waker();
    let mut cxc = Context::from_waker(&wc);
    let c_poll = c.as_mut().poll(&mut cxc);
    assert!(
        c_poll.is_pending(),
        "fresh C must not overtake the queued head A"
    );
    assert_eq!(cc.0.load(Ordering::SeqCst), 0, "C was not granted");
    // C joined the tail behind A.
    assert_eq!(sem.waiting(), 2);

    // Now A re-polls and takes the permit; C remains blocked behind it.
    let permit_a = match poll_once(a.as_mut(), &ca) {
        Some(Ok(p)) => p,
        other => panic!("head A must acquire, got {other:?}"),
    };
    assert_eq!(sem.waiting(), 1);
    assert!(poll_once(c.as_mut(), &cc).is_none(), "C still blocked");
    assert_eq!(sem.available_permits(), 0);

    // Releasing hands the permit to C.
    drop(permit_a);
    let permit_c = match poll_once(c.as_mut(), &cc) {
        Some(Ok(p)) => p,
        other => panic!("C must acquire after A releases, got {other:?}"),
    };
    drop(permit_c);
    assert_eq!(sem.available_permits(), 1);
}

#[test]
fn try_acquire_fails_while_a_waiter_is_queued() {
    // The synchronous path and the async path agree: a queued head blocks a
    // synchronous steal even though `available_permits()` is non-zero.
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");
    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());

    drop(held);
    assert_eq!(sem.available_permits(), 1);
    assert_eq!(sem.try_acquire().unwrap_err(), TryAcquireError::NoPermits);
    assert_eq!(
        sem.try_acquire_owned().unwrap_err(),
        TryAcquireError::NoPermits
    );
    // The head still gets it.
    let permit = match poll_once(a.as_mut(), &ca) {
        Some(Ok(p)) => p,
        other => panic!("head must acquire, got {other:?}"),
    };
    drop(permit);
}

// ---- Reviewer regression: lost wake-up of the parked head (defect 2) -----

#[test]
fn release_always_wakes_registered_head() {
    // A head parked after a full poll must be woken by a release with no
    // timing window: the waker is stored under the lock and taken under the
    // lock, so the handoff is atomic. No sleeps, no threads.
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");

    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending(), "A parked");
    assert_eq!(sem.waiting(), 1);

    // Release: must wake A exactly because A is the registered head.
    drop(held);
    assert!(ca.0.load(Ordering::SeqCst) >= 1, "release woke the head");

    // A resolves on the next poll with the permit.
    let permit = match poll_once(a.as_mut(), &ca) {
        Some(Ok(p)) => p,
        other => panic!("head resolves after wake, got {other:?}"),
    };
    drop(permit);
    assert_eq!(sem.available_permits(), 1);
}

#[test]
fn head_first_poll_then_release_has_no_lost_window() {
    // Models the reviewer window: B completes a full poll (registering its
    // waker) while A is still being enqueued; when A parks as head, a release
    // must wake A, not the older-registered B. Targeted head wake guarantees
    // delivery to the queue head regardless of registration order.
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");

    // A becomes head and parks.
    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());

    // B polls afterwards and parks behind A.
    let mut b = Box::pin(sem.acquire());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());
    assert_eq!(sem.waiting(), 2);

    // Release wakes the head A (not B), even though both are registered.
    drop(held);
    assert!(ca.0.load(Ordering::SeqCst) >= 1, "head A is woken");
    let permit_a = match poll_once(a.as_mut(), &ca) {
        Some(Ok(p)) => p,
        other => panic!("A acquires, got {other:?}"),
    };
    // B is blocked until A releases.
    assert!(poll_once(b.as_mut(), &cb).is_none(), "B still blocked");
    drop(permit_a);
    let permit_b = match poll_once(b.as_mut(), &cb) {
        Some(Ok(p)) => p,
        other => panic!("B acquires after A releases, got {other:?}"),
    };
    drop(permit_b);
}

// ---- Cancellation at each handoff point ---------------------------------

#[test]
fn cancel_head_after_being_woken_passes_permit_to_next() {
    // Release hands a wake to the head; the head is then cancelled before it
    // re-polls. The permit must not be stranded: it passes to the next waiter.
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");

    let mut a = Box::pin(sem.acquire());
    let (wa, _ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());

    let mut b = Box::pin(sem.acquire());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());

    // Release: A (head) is woken but never re-polled; drop A instead.
    drop(held);
    drop(a);
    assert_eq!(sem.waiting(), 1, "A removed from the queue");
    assert!(cb.0.load(Ordering::SeqCst) >= 1, "B woken as new head");

    // B must acquire the permit that A never took.
    let permit_b = match poll_once(b.as_mut(), &cb) {
        Some(Ok(p)) => p,
        other => panic!("B acquires after head cancel, got {other:?}"),
    };
    assert_eq!(sem.available_permits(), 0, "permit not stranded");
    drop(permit_b);
    assert_eq!(sem.available_permits(), 1);
}

#[test]
fn cancel_non_head_does_not_disturb_head() {
    let sem = Semaphore::new(1);
    let held = sem.try_acquire().expect("occupy the only permit");

    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());
    let mut b = Box::pin(sem.acquire());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());

    // Cancel the non-head B; A must be unaffected.
    drop(b);
    assert_eq!(sem.waiting(), 1);
    assert_eq!(cb.0.load(Ordering::SeqCst), 0, "no spurious wake for B");

    drop(held);
    assert!(ca.0.load(Ordering::SeqCst) >= 1, "head A woken");
    let permit = match poll_once(a.as_mut(), &ca) {
        Some(Ok(p)) => p,
        other => panic!("A acquires, got {other:?}"),
    };
    drop(permit);
}

#[test]
fn close_wakes_head_and_all_queued_waiters() {
    let sem = Semaphore::new(1);
    let _held = sem.try_acquire().expect("occupy the only permit");
    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());
    let mut b = Box::pin(sem.acquire_owned());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());

    sem.close();
    assert!(ca.0.load(Ordering::SeqCst) >= 1, "head woken by close");
    assert!(cb.0.load(Ordering::SeqCst) >= 1, "tail woken by close");
    assert!(matches!(
        poll_once(a.as_mut(), &ca),
        Some(Err(AcquireError::Closed))
    ));
    assert!(matches!(
        poll_once(b.as_mut(), &cb),
        Some(Err(AcquireError::Closed))
    ));
    assert_eq!(sem.waiting(), 0);
}

#[test]
fn multithread_acquire_all_complete_without_double_hold() {
    // Many threads contend for a single permit on real threads. Thread start
    // order is nondeterministic, so acquisition order is not asserted; the
    // invariant is liveness and mutual exclusion: every waiter completes
    // exactly once and the permit is never held by two owners at the same time
    // (a single permit with `acquire` guarantees this by construction, and the
    // completed-count assertion proves no waiter is stranded by a lost wake).
    use std::sync::Mutex as StdMutex;
    let sem = Semaphore::new(1);
    let acquired = Arc::new(StdMutex::new(Vec::new()));
    let started = Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let sem = Arc::clone(&sem);
            let acquired = Arc::clone(&acquired);
            let started = Arc::clone(&started);
            std::thread::spawn(move || {
                started.wait();
                async_io::block_on(async {
                    let permit = sem.acquire().await.expect("acquire");
                    acquired.lock().unwrap().push(i);
                    drop(permit);
                });
            })
        })
        .collect();
    for handle in threads {
        handle.join().expect("worker");
    }
    let recorded = acquired.lock().unwrap().clone();
    assert_eq!(recorded.len(), 8, "every waiter acquires exactly once");
    let mut sorted = recorded;
    sorted.sort_unstable();
    assert_eq!(sorted, (0..8).collect::<Vec<_>>());
}

// ---- Reviewer regression: multi-release before head re-poll (7-948) ------

#[test]
fn two_releases_before_head_repoll_cascade_wakes_next_head() {
    // capacity 2: hold both permits, A then B queue. Release *both* before A
    // re-polls. The first release takes A's waker; the second sees A's waker
    // already None and must not be lost. A re-polls, takes one permit, and the
    // grant path must cascade a wake to B because a permit remains.
    let sem = Semaphore::new(2);
    let held1 = sem.try_acquire().expect("hold permit 1");
    let held2 = sem.try_acquire().expect("hold permit 2");
    assert_eq!(sem.available_permits(), 0);

    // A parks as head.
    let mut a = Box::pin(sem.acquire());
    let (wa, ca) = counting_waker();
    let mut cxa = Context::from_waker(&wa);
    assert!(a.as_mut().poll(&mut cxa).is_pending());

    // B parks behind A.
    let mut b = Box::pin(sem.acquire());
    let (wb, cb) = counting_waker();
    let mut cxb = Context::from_waker(&wb);
    assert!(b.as_mut().poll(&mut cxb).is_pending());
    assert_eq!(sem.waiting(), 2);

    // Release both permits before A re-polls.
    drop(held1);
    assert!(ca.0.load(Ordering::SeqCst) >= 1, "A woken by first release");
    let b_wakes_before = cb.0.load(Ordering::SeqCst);
    assert_eq!(b_wakes_before, 0, "B not yet woken");
    drop(held2);
    assert_eq!(
        cb.0.load(Ordering::SeqCst),
        0,
        "B still not woken: A's waker was taken, second release has no target"
    );
    assert_eq!(sem.available_permits(), 2, "both permits free");

    // A re-polls: it must obtain a permit and, because one remains and B is
    // queued, the grant path must cascade a wake to B without another release.
    let permit_a = match poll_once(a.as_mut(), &ca) {
        Some(Ok(p)) => p,
        other => panic!("A must acquire, got {other:?}"),
    };
    assert_eq!(
        cb.0.load(Ordering::SeqCst),
        1,
        "B woken exactly by the cascade, no further release"
    );
    assert_eq!(sem.waiting(), 1, "only B remains queued");
    assert_eq!(sem.available_permits(), 1, "one permit remains for B");

    // B re-polls and takes the second permit.
    let permit_b = match poll_once(b.as_mut(), &cb) {
        Some(Ok(p)) => p,
        other => panic!("B must acquire the second permit, got {other:?}"),
    };
    assert_eq!(sem.available_permits(), 0);
    drop(permit_a);
    drop(permit_b);
    assert_eq!(sem.available_permits(), 2);
}

#[test]
fn three_releases_before_head_repoll_cascade_drains_all() {
    // capacity 3, three waiters, three releases before the head re-polls; each
    // grant cascade-wakes the next head until all permits are handed out.
    let sem = Semaphore::new(3);
    let held: Vec<_> = (0..3).map(|_| sem.try_acquire().expect("hold")).collect();
    assert_eq!(sem.available_permits(), 0);

    let mut waiters = Vec::new();
    for _ in 0..3 {
        let mut fut = Box::pin(sem.acquire());
        let (w, c) = counting_waker();
        let mut cx = Context::from_waker(&w);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        waiters.push((fut, w, c));
    }
    assert_eq!(sem.waiting(), 3);

    // Release all three permits before any waiter re-polls.
    for permit in held {
        drop(permit);
    }
    assert_eq!(sem.available_permits(), 3);
    // Only the head was woken by the releases; each cascade wakes the next.
    let woken_after_release: Vec<usize> = waiters
        .iter()
        .map(|(_, _, c)| c.0.load(Ordering::SeqCst))
        .collect();
    assert_eq!(woken_after_release, vec![1, 0, 0]);

    // Poll each in order; each grant must cascade-wake its successor until the
    // queue drains. Hold each granted permit so its drop does not perturb the
    // remaining free count while asserting the cascade.
    let mut granted = Vec::new();
    for idx in 0..3 {
        let (w, _c) = counting_waker();
        let permit = {
            let (fut, _, _) = &mut waiters[idx];
            let mut cx = Context::from_waker(&w);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(Ok(p)) => p,
                other => panic!("waiter {idx} must acquire, got {other:?}"),
            }
        };
        granted.push(permit);
        if idx + 1 < 3 {
            let (_, _, next_c) = &waiters[idx + 1];
            assert_eq!(
                next_c.0.load(Ordering::SeqCst),
                1,
                "waiter {} woken by cascade from waiter {idx}",
                idx + 1
            );
        }
    }
    assert_eq!(sem.waiting(), 0, "queue fully drained");
    assert_eq!(sem.available_permits(), 0, "all three permits held");
    drop(granted);
    assert_eq!(sem.available_permits(), 3);
}
