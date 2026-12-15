use super::*;

// ---- idle and lifetime --------------------------------------------------

#[test]
fn an_idle_connection_is_closed_at_the_idle_timeout() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(
            &runtime,
            config(1, 8).idle_timeout(Duration::from_secs(20)),
            &fake,
        );
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        settle().await;
        runtime.advance(Duration::from_secs(19));
        settle().await;
        assert_eq!(pool.stats().connections_open(), 1);
        runtime.advance(Duration::from_secs(2));
        settle().await;
        let stats = pool.stats();
        assert_eq!(stats.connections_open(), 0);
        assert_eq!(stats.closed_idle(), 1);
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
        // A later query simply opens a new connection.
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        assert_eq!(pool.stats().connections_opened(), 2);
    });
}

#[test]
fn without_a_lifetime_a_connection_that_turns_idle_after_a_busy_wakeup_is_closed() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(
            &runtime,
            config(1, 8)
                .max_lifetime(None)
                .idle_timeout(Duration::from_secs(20)),
            &fake,
        );
        let busy = pool.acquire(deadline(&pool)).await.unwrap();
        // The janitor wakes at the first idle deadline while the connection
        // is busy and finds nothing to schedule.
        runtime.advance(Duration::from_secs(25));
        settle().await;
        assert_eq!(pool.stats().connections_open(), 1);
        drop(busy);
        runtime.advance(Duration::from_secs(19));
        settle().await;
        assert_eq!(pool.stats().connections_open(), 1);
        runtime.advance(Duration::from_secs(2));
        settle().await;
        assert_eq!(pool.stats().connections_open(), 0);
        assert_eq!(pool.stats().closed_idle(), 1);
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
    });
}

#[test]
fn a_new_idle_connection_is_not_held_open_by_a_busy_one() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        // Threshold is 1, so the second lease triggers a second connection.
        let pool = pool_with(
            &runtime,
            config(2, 4)
                .max_lifetime(None)
                .idle_timeout(Duration::from_secs(20)),
            &fake,
        );
        let l1 = pool.acquire(deadline(&pool)).await.unwrap();
        runtime.advance(Duration::from_secs(10));
        let l2 = pool.acquire(deadline(&pool)).await.unwrap(); // scale-up starts
        drop(l2);
        settle().await;
        assert_eq!(pool.stats().connections_open(), 2);
        // The second connection went idle at t=10 and is due at t=30 while
        // the first stays busy.
        runtime.advance(Duration::from_secs(21));
        settle().await;
        assert_eq!(pool.stats().connections_open(), 1);
        assert_eq!(pool.stats().closed_idle(), 1);
        drop(l1);
    });
}

#[test]
fn a_new_idle_connection_is_closed_on_time_while_the_janitor_sleeps_on_a_long_lifetime() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        // The first connection's lifetime deadline is 600 s away, so the
        // janitor sleeps until then unless a new connection wakes it.
        let pool = pool_with(
            &runtime,
            config(2, 4)
                .max_lifetime(Some(Duration::from_secs(600)))
                .idle_timeout(Duration::from_secs(20)),
            &fake,
        );
        let l1 = pool.acquire(deadline(&pool)).await.unwrap();
        runtime.advance(Duration::from_secs(10));
        let l2 = pool.acquire(deadline(&pool)).await.unwrap(); // scale-up starts
        drop(l2);
        settle().await;
        assert_eq!(pool.stats().connections_open(), 2);
        // The second connection went idle at t=10 and is due at t=30 while
        // the first stays busy and the janitor's own deadline is t=600.
        runtime.advance(Duration::from_secs(21));
        settle().await;
        let stats = pool.stats();
        assert_eq!(stats.connections_open(), 1);
        assert_eq!(stats.closed_idle(), 1);
        drop(l1);
    });
}

#[test]
fn a_fresh_acquire_opens_a_new_connection_when_every_one_has_answered() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(2, 4), &fake);
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        let lease = pool.acquire_fresh(deadline(&pool)).await.unwrap();
        assert_eq!(fake.connects(), 2);
        assert!(
            !lease.is_reused(),
            "the new connection has answered nothing"
        );
    });
}

#[test]
fn a_fresh_acquire_falls_back_to_the_least_loaded_connection_when_the_pool_is_full() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 4), &fake);
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        let lease = pool.acquire_fresh(deadline(&pool)).await.unwrap();
        assert_eq!(fake.connects(), 1);
        assert!(lease.is_reused());
    });
}

#[test]
fn a_fresh_acquire_reuses_a_connection_that_has_not_answered_yet() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 4), &fake);
        let first = pool.acquire(deadline(&pool)).await.unwrap();
        let second = pool.acquire_fresh(deadline(&pool)).await.unwrap();
        assert_eq!(fake.connects(), 1);
        assert!(!second.is_reused());
        drop((first, second));
    });
}

#[test]
fn the_drain_grace_is_capped_by_the_lifetime() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        // Grace 5 s, lifetime 2 s: the hard close comes 2 s after draining.
        let pool = pool_with(
            &runtime,
            config(1, 8).max_lifetime(Some(Duration::from_secs(2))),
            &fake,
        );
        let held = pool.acquire(deadline(&pool)).await.unwrap();
        runtime.advance(Duration::from_millis(2100));
        settle().await;
        assert!(!fake.probe(0).closed.load(Ordering::SeqCst));
        runtime.advance(Duration::from_millis(2000));
        settle().await;
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
        drop(held);
    });
}

#[test]
fn an_old_connection_drains_and_a_new_one_takes_over() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(
            &runtime,
            config(1, 8).max_lifetime(Some(Duration::from_secs(60))),
            &fake,
        );
        let old = pool.acquire(deadline(&pool)).await.unwrap();
        runtime.advance(Duration::from_secs(61));
        settle().await;
        // Past its lifetime: still open for its in-flight query, but taking
        // no new ones.
        assert_eq!(pool.stats().connections_open(), 1);
        let next = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(!Arc::ptr_eq(next.conn(), old.conn()));
        assert_eq!(pool.stats().connections_open(), 2);
        assert_eq!(fake.connects(), 2);
        drop(old);
        let stats = pool.stats();
        assert_eq!(stats.closed_lifetime(), 1);
        assert_eq!(stats.connections_open(), 1);
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
        assert!(!fake.probe(1).closed.load(Ordering::SeqCst));
        drop(next);
    });
}

#[test]
fn a_draining_connection_is_hard_closed_after_the_grace_period() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(
            &runtime,
            config(1, 8).max_lifetime(Some(Duration::from_secs(60))),
            &fake,
        );
        let held = pool.acquire(deadline(&pool)).await.unwrap();
        runtime.advance(Duration::from_secs(61));
        settle().await;
        assert!(!fake.probe(0).closed.load(Ordering::SeqCst));
        runtime.advance(Duration::from_secs(5)); // grace is 5 s
        settle().await;
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
        assert_eq!(pool.stats().closed_lifetime(), 1);
        assert_eq!(pool.stats().connections_open(), 0);
        // The lease that outlived its connection still releases cleanly.
        assert_eq!(pool.stats().in_flight(), 1);
        drop(held);
        assert_eq!(pool.stats().in_flight(), 0);
        assert_eq!(pool.stats().closed_lifetime(), 1);
        assert_eq!(permits(&pool), 8);
    });
}

#[test]
fn without_a_lifetime_a_connection_is_never_rotated() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(
            &runtime,
            config(1, 8)
                .max_lifetime(None)
                .idle_timeout(Duration::from_secs(3600)),
            &fake,
        );
        let busy = pool.acquire(deadline(&pool)).await.unwrap();
        runtime.advance(Duration::from_secs(3000));
        settle().await;
        assert_eq!(pool.stats().connections_open(), 1);
        let again = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(Arc::ptr_eq(again.conn(), busy.conn()));
        assert_eq!(pool.stats().closed_lifetime(), 0);
    });
}

#[test]
fn sweep_applies_the_policy_immediately() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 8), &fake);
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        fake.probe(0).alive_flag.store(false, Ordering::SeqCst);
        pool.sweep();
        assert_eq!(pool.stats().connections_open(), 0);
        assert_eq!(pool.stats().closed_error(), 1);
    });
}

// ---- ownership ----------------------------------------------------------

#[test]
fn dropping_the_pool_closes_connections_and_ends_every_task() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(2, 8), &fake);
        let l1 = pool.acquire(deadline(&pool)).await.unwrap();
        let l2 = pool.acquire(deadline(&pool)).await.unwrap();
        drop((l1, l2));
        settle().await;
        assert!(runtime.task_count() >= 1, "the janitor is running");
        let probe = fake.probe(0);
        assert!(!probe.closed.load(Ordering::SeqCst));
        drop(pool);
        settle().await;
        assert!(probe.closed.load(Ordering::SeqCst));
        assert_eq!(runtime.task_count(), 0);
    });
}

#[test]
fn connection_change_wakes_observers_after_releasing_pool_lock() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        use std::task::{Context, Wake, Waker};

        struct LockProbe {
            shared: Weak<Shared<Fake, ManualExecutor>>,
            unlocked: AtomicBool,
        }

        impl Wake for LockProbe {
            fn wake(self: Arc<Self>) {
                if let Some(shared) = self.shared.upgrade() {
                    self.unlocked
                        .store(shared.state.try_lock().is_ok(), Ordering::SeqCst);
                }
            }
        }

        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 1), &fake);
        let listener = pool.shared.wake.listen();
        let probe = Arc::new(LockProbe {
            shared: Arc::downgrade(&pool.shared),
            unlocked: AtomicBool::new(false),
        });
        let waker = Waker::from(probe.clone());
        let mut wait = std::pin::pin!(listener.wait());
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(listener.is_notified());
        assert!(probe.unlocked.load(Ordering::SeqCst));
        lease.complete();
    });
}
