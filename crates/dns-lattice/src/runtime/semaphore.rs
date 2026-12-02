//! A bounded, fair (FIFO) async semaphore.
//!
//! This replaces `tokio::sync::Semaphore` for admission control in the pooled
//! transports. It is runtime-neutral: waiters park by storing their [`Waker`]
//! in the shared state and are woken by the releasing side, so any executor
//! (`async-io`, `futures::executor`, Tokio, or a custom one) may drive it. No
//! runtime crate is referenced.
//!
//! # Semantics
//!
//! - **Bounded.** A semaphore is created with a fixed capacity; the number of
//!   issued permits never exceeds it.
//! - **Fair.** Waiters are served in the order their [`Semaphore::acquire`]
//!   future was created. A waiter queued before another is granted a permit
//!   before it, even if permits are handed back in between. A fresh caller that
//!   arrives while waiters are queued never takes the immediate path; it joins
//!   the tail.
//! - **No lost wake-ups (targeted handoff).** The queue head's [`Waker`] is
//!   stored in the shared state and refreshed under the lock on every poll. A
//!   release, a head cancellation, or a close swaps the head waker out *under
//!   the lock* and wakes it *outside* the lock. The decision to wake and the
//!   registration it targets are the same locked operation, so a wake can never
//!   be delivered to a different or stale listener or be discarded while the
//!   head is parked.
//! - **Cancel/drop safe.** Dropping an [`Acquire`] or [`AcquireOwned`] future
//!   removes its queue entry; if it was the head, the next waiter is woken.
//!   Dropping a [`Permit`] or [`OwnedPermit`] returns its permit to the pool
//!   and hands it to the head.
//! - **Explicit lifetimes.** [`acquire`](Semaphore::acquire) borrows the
//!   semaphore; [`acquire_owned`](Semaphore::acquire_owned) returns an
//!   [`OwnedPermit`] that owns an `Arc<Semaphore>`, so the pool outlives the
//!   permit, mirroring `tokio::sync::OwnedSemaphorePermit`.
//!
//! The protocol keeps a single FIFO queue of waiters and a free-permit counter.
//! A waiter is admitted when it is the head, the semaphore is open, and a
//! permit is free. Waking is never done while the state lock is held, so a
//! waker that re-enters the semaphore cannot deadlock it.

use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
};

/// State shared by a semaphore and its waiters.
struct Shared {
    /// Permits currently free for acquisition.
    available: usize,
    /// The fixed capacity, used to clamp releases.
    capacity: usize,
    /// Set once the semaphore is closed; all waiters fail from then on.
    closed: bool,
    /// FIFO queue of blocked waiters. The front entry is the head.
    queue: VecDeque<Waiter>,
    /// Monotonic id source so a waiter can locate its own entry.
    next_id: u64,
}

struct Waiter {
    id: u64,
    /// The waker to run when this waiter becomes eligible. `None` while a wake
    /// has been handed to a task that has not polled again yet; the entry then
    /// keeps its queue position but has nothing to wake.
    waker: Option<Waker>,
}

impl Waiter {
    /// Takes the waker out for an outside-the-lock wake, if one is registered.
    fn take_waker(&mut self) -> Option<Waker> {
        self.waker.take()
    }
}

/// A bounded, fair async semaphore.
///
/// See the [module documentation](self) for the contract.
pub struct Semaphore {
    state: Mutex<Shared>,
}

/// Outcome of [`Semaphore::try_acquire`] and [`Semaphore::try_acquire_owned`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TryAcquireError {
    /// No permits are currently available.
    NoPermits,
    /// The semaphore is closed.
    Closed,
}

/// Reason an acquisition future failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireError {
    /// The semaphore was closed before a permit could be granted.
    Closed,
}

impl fmt::Display for TryAcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TryAcquireError::NoPermits => f.write_str("no permits available"),
            TryAcquireError::Closed => f.write_str("semaphore closed"),
        }
    }
}

impl std::error::Error for TryAcquireError {}

impl fmt::Display for AcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("semaphore closed")
    }
}

impl std::error::Error for AcquireError {}

/// What a single state step decided; the caller performs any wake after the
/// lock is released.
enum Step {
    /// A permit was granted to this waiter. Carries the waker of the new head
    /// when a permit remains and another waiter is queued, so the caller can
    /// cascade the wake after dropping the lock.
    Granted(Option<Waker>),
    /// The semaphore is (or became) closed.
    Closed,
    /// The waiter is queued and must be polled again when woken.
    Parked,
}

impl Semaphore {
    /// Creates a semaphore with `capacity` permits.
    ///
    /// `capacity == 0` is valid: it grants no permit until one is released, so
    /// waiters block until a permit becomes free. Returns `Arc<Self>` so the
    /// owned-acquisition path can clone it.
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(Shared {
                available: capacity,
                capacity,
                closed: false,
                queue: VecDeque::new(),
                next_id: 0,
            }),
        })
    }

    /// The number of free permits.
    ///
    /// This is the raw free-permit counter. It can be non-zero while waiters
    /// are queued during a release window: a permit freed by releasing a
    /// permit counts here until a queued head is granted it. A fresh caller
    /// cannot use such a permit —
    /// [`try_acquire`](Self::try_acquire) returns `NoPermits` while the queue
    /// is non-empty and [`acquire`](Self::acquire) parks — so a non-zero value
    /// with `waiting() > 0` does not mean a newcomer can be admitted
    /// immediately.
    pub fn available_permits(&self) -> usize {
        self.lock().available
    }

    /// The fixed capacity of the semaphore.
    pub fn capacity(&self) -> usize {
        self.lock().capacity
    }

    /// The number of waiters currently queued.
    pub fn waiting(&self) -> usize {
        self.lock().queue.len()
    }

    /// Whether the semaphore has been closed.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Closes the semaphore, waking every waiter with [`AcquireError::Closed`].
    ///
    /// Permits already issued by [`try_acquire`](Self::try_acquire) remain
    /// valid; only new acquisitions fail.
    pub fn close(&self) {
        let wakers = {
            let mut state = self.lock();
            if state.closed {
                return;
            }
            state.closed = true;
            // Take every waiter's waker; wake them after the lock is released.
            state
                .queue
                .iter_mut()
                .filter_map(Waiter::take_waker)
                .collect::<Vec<_>>()
        };
        for waker in wakers {
            wake(waker);
        }
    }

    /// Acquires a permit without blocking.
    ///
    /// Succeeds only when a permit is free and no waiter is queued ahead;
    /// this preserves FIFO fairness for callers that arrive later.
    pub fn try_acquire(&self) -> Result<Permit<'_>, TryAcquireError> {
        let mut state = self.lock();
        if state.closed {
            return Err(TryAcquireError::Closed);
        }
        if state.available > 0 && state.queue.is_empty() {
            state.available -= 1;
            return Ok(Permit { sem: self });
        }
        Err(TryAcquireError::NoPermits)
    }

    /// Acquires an owned permit without blocking; see [`try_acquire`].
    ///
    /// [`try_acquire`]: Self::try_acquire
    pub fn try_acquire_owned(self: &Arc<Self>) -> Result<OwnedPermit, TryAcquireError> {
        let mut state = self.lock();
        if state.closed {
            return Err(TryAcquireError::Closed);
        }
        if state.available > 0 && state.queue.is_empty() {
            state.available -= 1;
            return Ok(OwnedPermit {
                sem: Arc::clone(self),
            });
        }
        Err(TryAcquireError::NoPermits)
    }

    /// Acquires a permit, waiting in FIFO order until one is available.
    ///
    /// The returned future borrows `self`; the permit is released when the
    /// returned [`Permit`] is dropped and the future may be dropped at any
    /// point without losing a wake-up.
    pub fn acquire(&self) -> Acquire<'_> {
        Acquire {
            sem: self,
            id: None,
            done: false,
        }
    }

    /// Acquires an owned permit that keeps the semaphore alive.
    ///
    /// Mirrors `tokio::sync::Semaphore::acquire_owned`: the returned
    /// [`OwnedPermit`] owns an `Arc<Semaphore>`, so it may outlive callers
    /// that only borrowed the pool.
    pub fn acquire_owned(self: &Arc<Self>) -> AcquireOwned {
        AcquireOwned {
            sem: Arc::clone(self),
            id: None,
            done: false,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns one permit and wakes the head waiter, if any.
    ///
    /// The free count is always raised (clamped to capacity) before the head is
    /// woken, so a cancelled head that never re-polls cannot strand the permit:
    /// the wake target may change, but the permit stays in `available` for the
    /// next eligible waiter. FIFO is preserved by [`poll_acquire`] admitting a
    /// queued waiter only when it is the head, and a fresh caller only when the
    /// queue is empty.
    fn release(&self) {
        let head_waker = {
            let mut state = self.lock();
            state.available = (state.available + 1).min(state.capacity);
            state.queue.front_mut().and_then(Waiter::take_waker)
        };
        if let Some(waker) = head_waker {
            wake(waker);
        }
    }
}

/// Runs a waker outside the state lock.
fn wake(waker: Waker) {
    waker.wake();
}

/// Polls one acquisition step for the waiter tracked by `id`.
///
/// Returns the [`Step`]; on `Granted`/`Closed` the caller finishes, on `Parked`
/// it should return [`Poll::Pending`]. When `Parked`, this waiter's waker has
/// been stored (if it is not the head, it is refreshed in place; if it is the
/// head, a previously taken waker is restored).
fn poll_acquire(
    sem: &Semaphore,
    id: &mut Option<u64>,
    done: &mut bool,
    cx: &mut Context<'_>,
) -> Step {
    let mut state = sem.lock();
    if state.closed {
        if let Some(existing) = id.take() {
            remove_queued(&mut state, existing);
        }
        *done = true;
        return Step::Closed;
    }

    let is_head = id
        .map(|id| state.queue.front().map(|w| w.id) == Some(id))
        .unwrap_or(false);

    // Immediate grant only when this waiter is the head (or no one is queued)
    // and a permit is free. A fresh waiter with a queued head must not take
    // the fast path; it joins the tail below.
    if (is_head || state.queue.is_empty()) && state.available > 0 {
        if let Some(existing) = id.take() {
            remove_queued(&mut state, existing);
        }
        state.available -= 1;
        *done = true;
        // Cascade: another permit may still be free while waiters remain (for
        // example, several permits were released before this head re-polled).
        // Take the new head's waker under the lock so the caller can wake it
        // after the lock is dropped, rather than stranding the remaining
        // permit because the new head was never notified.
        let next = if state.available > 0 {
            state.queue.front_mut().and_then(Waiter::take_waker)
        } else {
            None
        };
        drop(state);
        return Step::Granted(next);
    }

    match *id {
        None => {
            let next = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            state.queue.push_back(Waiter {
                id: next,
                waker: Some(cx.waker().clone()),
            });
            *id = Some(next);
        }
        Some(existing) => {
            if let Some(entry) = state.queue.iter_mut().find(|w| w.id == existing)
                && entry
                    .waker
                    .as_ref()
                    .is_none_or(|w| !w.will_wake(cx.waker()))
            {
                entry.waker = Some(cx.waker().clone());
            }
        }
    }
    Step::Parked
}

/// Removes a specific queued waiter, if present.
fn remove_queued(state: &mut Shared, id: u64) {
    if let Some(pos) = state.queue.iter().position(|w| w.id == id) {
        state.queue.remove(pos);
    }
}

/// Cancels a queued waiter, waking the head if removal made it the new head.
///
/// Shared by every acquisition future's `Drop`. The next head's waker is taken
/// under the lock and woken after the lock is released.
fn cancel_waiter(sem: &Semaphore, id: &mut Option<u64>, done: bool) {
    let Some(existing) = id.take() else {
        return;
    };
    if done {
        return;
    }
    let waker = {
        let mut state = sem.lock();
        let was_head = state.queue.front().map(|w| w.id) == Some(existing);
        remove_queued(&mut state, existing);
        if was_head {
            // The permit (if free) may now satisfy the next waiter.
            state.queue.front_mut().and_then(Waiter::take_waker)
        } else {
            None
        }
    };
    if let Some(waker) = waker {
        wake(waker);
    }
}

/// A permit borrowed from a [`Semaphore`]; released on drop.
pub struct Permit<'a> {
    sem: &'a Semaphore,
}

impl fmt::Debug for Permit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Permit").finish_non_exhaustive()
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.sem.release();
    }
}

/// A shared permit that owns its semaphore; released on drop.
pub struct OwnedPermit {
    sem: Arc<Semaphore>,
}

impl fmt::Debug for OwnedPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedPermit").finish_non_exhaustive()
    }
}

impl Drop for OwnedPermit {
    fn drop(&mut self) {
        self.sem.release();
    }
}

/// The future returned by [`Semaphore::acquire`].
#[must_use = "acquire does nothing unless polled or awaited"]
pub struct Acquire<'a> {
    sem: &'a Semaphore,
    id: Option<u64>,
    done: bool,
}

impl<'a> Future for Acquire<'a> {
    type Output = Result<Permit<'a>, AcquireError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Err(AcquireError::Closed));
        }
        match poll_acquire(this.sem, &mut this.id, &mut this.done, cx) {
            Step::Granted(next) => {
                // Cascade wake for a still-queued head, outside the state lock.
                if let Some(waker) = next {
                    wake(waker);
                }
                Poll::Ready(Ok(Permit { sem: this.sem }))
            }
            Step::Closed => Poll::Ready(Err(AcquireError::Closed)),
            Step::Parked => Poll::Pending,
        }
    }
}

impl Drop for Acquire<'_> {
    fn drop(&mut self) {
        cancel_waiter(self.sem, &mut self.id, self.done);
    }
}

/// The future returned by [`Semaphore::acquire_owned`].
#[must_use = "acquire_owned does nothing unless polled or awaited"]
pub struct AcquireOwned {
    sem: Arc<Semaphore>,
    id: Option<u64>,
    done: bool,
}

impl Future for AcquireOwned {
    type Output = Result<OwnedPermit, AcquireError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Err(AcquireError::Closed));
        }
        match poll_acquire(&this.sem, &mut this.id, &mut this.done, cx) {
            Step::Granted(next) => {
                // Cascade wake for a still-queued head, outside the state lock.
                if let Some(waker) = next {
                    wake(waker);
                }
                Poll::Ready(Ok(OwnedPermit {
                    sem: Arc::clone(&this.sem),
                }))
            }
            Step::Closed => Poll::Ready(Err(AcquireError::Closed)),
            Step::Parked => Poll::Pending,
        }
    }
}

impl Drop for AcquireOwned {
    fn drop(&mut self) {
        cancel_waiter(&self.sem, &mut self.id, self.done);
    }
}

#[cfg(test)]
#[path = "semaphore/tests.rs"]
mod tests;
