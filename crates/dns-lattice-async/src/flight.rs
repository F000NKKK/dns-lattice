//! In-flight query coalescing.
//!
//! Concurrent cache misses for the same cache key share one upstream query.
//! The first caller to miss registers a *flight* and becomes its *leader*; every
//! later caller that finds the flight becomes a *follower* and waits for the
//! leader's published outcome instead of querying the upstream itself.
//!
//! # Cancellation
//!
//! Nothing is spawned: the leader runs inside its own `resolve` future. If that
//! future is dropped before it publishes, the [`LeaderGuard`] marks the flight
//! abandoned and unregisters it. Every waiting follower wakes and goes round
//! again; the first to register becomes the new leader, so a cancelled caller
//! never strands the others, and the scheme works on any executor.
//!
//! # Locking
//!
//! A flight shard's lock is held only to look up, register or remove one map
//! entry. No user code, no await and no sink callback runs under it.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_lattice::runtime::completion::Completion;

/// Number of flight shards: a power of two.
const FLIGHT_SHARDS: usize = 16;

/// What a waiting follower learned.
pub enum Wait<T> {
    /// The leader finished.
    Done(T),
    /// The leader was cancelled; the follower must retry.
    Abandoned,
}

struct Registered<T> {
    key: Box<[u8]>,
    flight: Arc<Flight<T>>,
}

struct Flight<T> {
    completed: Completion<Wait<T>>,
}

impl<T> Flight<T> {
    fn new() -> Self {
        Self {
            completed: Completion::new(),
        }
    }

    fn follow(self: &Arc<Self>) -> Follower<T> {
        Follower {
            flight: Arc::clone(self),
        }
    }
}

/// The registry of in-flight queries.
pub struct Flights<T> {
    shards: [Mutex<HashMap<u64, Registered<T>>>; FLIGHT_SHARDS],
    hasher: RandomState,
}

/// The result of asking to resolve a key.
pub enum Join<T> {
    /// Another query is already resolving this key.
    Follow(Follower<T>),
    /// The caller is the leader.
    Lead(LeaderGuard<T>),
}

/// A waiting query.
pub struct Follower<T> {
    flight: Arc<Flight<T>>,
}

impl<T> Follower<T> {
    /// Borrows the single published outcome while this follower owns the
    /// flight. No result or nested reference-counted handle is cloned.
    pub async fn wait(&self) -> &Wait<T> {
        self.flight.completed.wait().await
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T> Flights<T> {
    pub fn new() -> Self {
        Flights {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            hasher: RandomState::new(),
        }
    }

    /// The keyed hash of `key`.
    pub fn hash(&self, key: &[u8]) -> u64 {
        self.hasher.hash_one(key)
    }

    fn shard(&self, hash: u64) -> &Mutex<HashMap<u64, Registered<T>>> {
        &self.shards[(hash >> 32) as usize & (FLIGHT_SHARDS - 1)]
    }

    /// Joins the flight for `key`, or registers a new one led by the caller.
    ///
    /// Two different keys whose 64-bit hashes collide never share a flight:
    /// the later one leads an unregistered, private flight.
    pub fn join_or_lead(self: &Arc<Self>, hash: u64, key: &[u8]) -> Join<T> {
        let mut shard = lock(self.shard(hash));
        match shard.get(&hash) {
            Some(registered) if *registered.key == *key => Join::Follow(registered.flight.follow()),
            Some(_) => Join::Lead(LeaderGuard {
                flights: Arc::clone(self),
                hash,
                flight: Arc::new(Flight::new()),
                registered: false,
                finished: false,
            }),
            None => {
                let flight = Arc::new(Flight::new());
                shard.insert(
                    hash,
                    Registered {
                        key: key.into(),
                        flight: Arc::clone(&flight),
                    },
                );
                Join::Lead(LeaderGuard {
                    flights: Arc::clone(self),
                    hash,
                    flight,
                    registered: true,
                    finished: false,
                })
            }
        }
    }

    /// Removes the flight registered under `hash` if it is the same flight.
    fn unregister(&self, hash: u64, flight: &Arc<Flight<T>>) {
        let mut shard = lock(self.shard(hash));
        if shard
            .get(&hash)
            .is_some_and(|registered| Arc::ptr_eq(&registered.flight, flight))
        {
            shard.remove(&hash);
        }
    }

    /// Whether there are no registered flights.
    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(|shard| lock(shard).is_empty())
    }

    /// Number of registered flights.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|shard| lock(shard).len()).sum()
    }
}

impl<T> Default for Flights<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The leader's handle on its flight. Dropping it without calling
/// [`LeaderGuard::finish`] abandons the flight.
pub struct LeaderGuard<T> {
    flights: Arc<Flights<T>>,
    hash: u64,
    flight: Arc<Flight<T>>,
    registered: bool,
    finished: bool,
}

impl<T> LeaderGuard<T> {
    /// A follower of this flight, so the leader itself can wait for a result
    /// that a background task will publish.
    pub fn follower(&self) -> Follower<T> {
        self.flight.follow()
    }

    /// Unregisters the flight, then publishes `outcome` to the followers that
    /// already joined. The outcome is built only if there are any.
    ///
    /// The caller attempts any cache insertion before finishing. If insertion
    /// was rejected or invalidated, a later query may start another flight.
    pub fn finish(mut self, outcome: impl FnOnce() -> T) {
        if self.registered {
            self.flights.unregister(self.hash, &self.flight);
        }
        // The leader is the only remaining owner when there are no followers.
        if Arc::strong_count(&self.flight) > 1 {
            let outcome = outcome();
            self.finished = true;
            let _ = self.flight.completed.complete(Wait::Done(outcome));
        } else {
            self.finished = true;
        }
    }
}

impl<T> Drop for LeaderGuard<T> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if self.registered {
            self.flights.unregister(self.hash, &self.flight);
        }
        let _ = self.flight.completed.complete(Wait::Abandoned);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<T>(future: impl std::future::Future<Output = T>) -> T {
        use std::time::{Duration, Instant};
        let mut runtime = async_lattice::native::Runtime::new().unwrap();
        runtime
            .block_on_until(Instant::now() + Duration::from_secs(5), future)
            .unwrap()
    }

    fn flights() -> Arc<Flights<u8>> {
        Arc::new(Flights::new())
    }

    #[test]
    fn the_first_caller_leads_and_later_callers_follow() {
        let flights = flights();
        let leader = match flights.join_or_lead(1, b"key") {
            Join::Lead(guard) => guard,
            Join::Follow(_) => panic!("first caller must lead"),
        };
        assert_eq!(flights.len(), 1);
        let follower = match flights.join_or_lead(1, b"key") {
            Join::Follow(follower) => follower,
            Join::Lead(_) => panic!("second caller must follow"),
        };
        leader.finish(|| 7);
        assert_eq!(flights.len(), 0);
        match run(follower.wait()) {
            Wait::Done(7) => {}
            _ => panic!("follower must receive the published outcome"),
        }
    }

    #[test]
    fn a_follower_made_from_the_guard_receives_the_outcome() {
        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(3, b"key") else {
            panic!("first caller must lead");
        };
        let follower = leader.follower();
        assert_eq!(flights.len(), 1);
        leader.finish(|| 8);
        assert!(matches!(run(follower.wait()), Wait::Done(8)));
    }

    #[test]
    fn a_follower_made_from_a_dropped_guard_is_abandoned() {
        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(4, b"key") else {
            panic!("first caller must lead");
        };
        let follower = leader.follower();
        drop(leader);
        assert!(matches!(run(follower.wait()), Wait::Abandoned));
    }

    #[test]
    fn a_dropped_leader_abandons_its_followers_and_unregisters() {
        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(2, b"key") else {
            panic!("first caller must lead");
        };
        let Join::Follow(follower) = flights.join_or_lead(2, b"key") else {
            panic!("second caller must follow");
        };
        drop(leader);
        assert_eq!(flights.len(), 0);
        assert!(matches!(run(follower.wait()), Wait::Abandoned));
        assert!(matches!(flights.join_or_lead(2, b"key"), Join::Lead(_)));
    }

    #[test]
    fn a_hash_collision_never_shares_a_flight() {
        let flights = flights();
        let Join::Lead(first) = flights.join_or_lead(3, b"first") else {
            panic!("first caller must lead");
        };
        let Join::Lead(second) = flights.join_or_lead(3, b"second") else {
            panic!("a different key with the same hash must lead its own flight");
        };
        // The private flight neither registers nor removes the other's entry.
        assert_eq!(flights.len(), 1);
        second.finish(|| 7);
        assert_eq!(flights.len(), 1);
        first.finish(|| 7);
        assert_eq!(flights.len(), 0);
    }

    #[test]
    fn finishing_without_followers_does_not_build_the_outcome() {
        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(4, b"key") else {
            panic!("first caller must lead");
        };
        leader.finish(|| panic!("no follower is waiting"));
    }

    #[test]
    fn a_pending_follower_completes_on_async_lattice() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(7, b"key") else {
            panic!("first caller must lead");
        };
        let follower = leader.follower();
        let mut wait = Box::pin(follower.wait());
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(wait.as_mut().poll(&mut context), Poll::Pending));
        leader.finish(|| 7);
        assert!(matches!(run(wait), Wait::Done(7)));
    }

    #[test]
    fn completion_wakes_each_live_follower_after_another_is_cancelled() {
        use std::future::Future;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(9, b"key") else {
            panic!("first caller must lead");
        };
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut context = Context::from_waker(&waker);
        let first_follower = leader.follower();
        let second_follower = leader.follower();
        let cancelled_follower = leader.follower();
        let mut first = Box::pin(first_follower.wait());
        let mut second = Box::pin(second_follower.wait());
        let mut cancelled = Box::pin(cancelled_follower.wait());
        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));
        assert!(matches!(second.as_mut().poll(&mut context), Poll::Pending));
        assert!(matches!(
            cancelled.as_mut().poll(&mut context),
            Poll::Pending
        ));
        drop(cancelled);
        drop(cancelled_follower);
        leader.finish(|| 7);
        assert_eq!(counter.0.load(Ordering::SeqCst), 2);
        assert!(matches!(run(first), Wait::Done(7)));
        assert!(matches!(run(second), Wait::Done(7)));
    }

    #[test]
    fn followers_borrow_the_same_published_outcome() {
        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(13, b"key") else {
            panic!("first caller must lead");
        };
        let first = leader.follower();
        let second = leader.follower();
        leader.finish(|| 8);
        let a = run(first.wait());
        let b = run(second.wait());
        assert!(std::ptr::eq(a, b));
        assert!(matches!(a, Wait::Done(8)));
    }

    #[test]
    fn panicking_outcome_builder_abandons_waiting_followers() {
        let flights = flights();
        let Join::Lead(leader) = flights.join_or_lead(8, b"key") else {
            panic!("first caller must lead");
        };
        let follower = leader.follower();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            leader.finish(|| panic!("outcome failed"));
        }));
        assert!(result.is_err());
        assert_eq!(flights.len(), 0);
        assert!(matches!(run(follower.wait()), Wait::Abandoned));
    }
}
