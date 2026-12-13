use super::*;

// ---- idle and lifetime --------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_closed_at_the_idle_timeout() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8).idle_timeout(Duration::from_secs(20)), &fake);
    pool.acquire(deadline()).await.unwrap().complete();
    settle().await;
    tokio::time::advance(Duration::from_secs(19)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    let stats = pool.stats();
    assert_eq!(stats.connections_open(), 0);
    assert_eq!(stats.closed_idle(), 1);
    assert!(fake.probe(0).closed.load(Ordering::SeqCst));
    // A later query simply opens a new connection.
    pool.acquire(deadline()).await.unwrap().complete();
    assert_eq!(pool.stats().connections_opened(), 2);
}

#[tokio::test(start_paused = true)]
async fn activity_defers_the_idle_close_and_a_busy_connection_never_idles() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8).idle_timeout(Duration::from_secs(20)), &fake);
    let busy = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1, "in flight, not idle");
    drop(busy); // idle clock restarts here
    tokio::time::advance(Duration::from_secs(15)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    pool.acquire(deadline()).await.unwrap().complete(); // activity
    tokio::time::advance(Duration::from_secs(15)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1, "idle clock was reset");
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 0);
    assert_eq!(pool.stats().closed_idle(), 1);
}

#[tokio::test(start_paused = true)]
async fn without_a_lifetime_a_connection_that_turns_idle_after_a_busy_wakeup_is_closed() {
    let fake = Fake::new();
    let pool = pool_with(
        config(1, 8)
            .max_lifetime(None)
            .idle_timeout(Duration::from_secs(20)),
        &fake,
    );
    let busy = pool.acquire(deadline()).await.unwrap();
    // The janitor wakes at the first idle deadline while the connection
    // is busy and finds nothing to schedule.
    tokio::time::advance(Duration::from_secs(25)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    drop(busy);
    tokio::time::advance(Duration::from_secs(19)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 0);
    assert_eq!(pool.stats().closed_idle(), 1);
    assert!(fake.probe(0).closed.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn activity_defers_the_idle_close_without_a_lifetime() {
    let fake = Fake::new();
    let pool = pool_with(
        config(1, 8)
            .max_lifetime(None)
            .idle_timeout(Duration::from_secs(20)),
        &fake,
    );
    let busy = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1, "in flight, not idle");
    drop(busy);
    tokio::time::advance(Duration::from_secs(15)).await;
    settle().await;
    pool.acquire(deadline()).await.unwrap().complete();
    tokio::time::advance(Duration::from_secs(15)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 0);
    assert_eq!(pool.stats().closed_idle(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_new_idle_connection_is_not_held_open_by_a_busy_one() {
    let fake = Fake::new();
    // Threshold is 1, so the second lease triggers a second connection.
    let pool = pool_with(
        config(2, 4)
            .max_lifetime(None)
            .idle_timeout(Duration::from_secs(20)),
        &fake,
    );
    let l1 = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(10)).await;
    let l2 = pool.acquire(deadline()).await.unwrap(); // scale-up starts
    drop(l2);
    settle().await;
    assert_eq!(pool.stats().connections_open(), 2);
    // The second connection went idle at t=10 and is due at t=30 while
    // the first stays busy.
    tokio::time::advance(Duration::from_secs(21)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    assert_eq!(pool.stats().closed_idle(), 1);
    drop(l1);
}

#[tokio::test(start_paused = true)]
async fn a_new_idle_connection_is_closed_on_time_while_the_janitor_sleeps_on_a_long_lifetime() {
    let fake = Fake::new();
    // The first connection's lifetime deadline is 600 s away, so the
    // janitor sleeps until then unless a new connection wakes it.
    let pool = pool_with(
        config(2, 4)
            .max_lifetime(Some(Duration::from_secs(600)))
            .idle_timeout(Duration::from_secs(20)),
        &fake,
    );
    let l1 = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(10)).await;
    let l2 = pool.acquire(deadline()).await.unwrap(); // scale-up starts
    drop(l2);
    settle().await;
    assert_eq!(pool.stats().connections_open(), 2);
    // The second connection went idle at t=10 and is due at t=30 while
    // the first stays busy and the janitor's own deadline is t=600.
    tokio::time::advance(Duration::from_secs(21)).await;
    settle().await;
    let stats = pool.stats();
    assert_eq!(stats.connections_open(), 1);
    assert_eq!(stats.closed_idle(), 1);
    drop(l1);
}

#[tokio::test(start_paused = true)]
async fn a_fresh_acquire_opens_a_new_connection_when_every_one_has_answered() {
    let fake = Fake::new();
    let pool = pool_with(config(2, 4), &fake);
    pool.acquire(deadline()).await.unwrap().complete();
    let lease = pool.acquire_fresh(deadline()).await.unwrap();
    assert_eq!(fake.connects(), 2);
    assert!(
        !lease.is_reused(),
        "the new connection has answered nothing"
    );
}

#[tokio::test(start_paused = true)]
async fn a_fresh_acquire_falls_back_to_the_least_loaded_connection_when_the_pool_is_full() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 4), &fake);
    pool.acquire(deadline()).await.unwrap().complete();
    let lease = pool.acquire_fresh(deadline()).await.unwrap();
    assert_eq!(fake.connects(), 1);
    assert!(lease.is_reused());
}

#[tokio::test(start_paused = true)]
async fn a_fresh_acquire_reuses_a_connection_that_has_not_answered_yet() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 4), &fake);
    let first = pool.acquire(deadline()).await.unwrap();
    let second = pool.acquire_fresh(deadline()).await.unwrap();
    assert_eq!(fake.connects(), 1);
    assert!(!second.is_reused());
    drop((first, second));
}

#[tokio::test(start_paused = true)]
async fn the_drain_grace_is_capped_by_the_lifetime() {
    let fake = Fake::new();
    // Grace 5 s, lifetime 2 s: the hard close comes 2 s after draining.
    let pool = pool_with(
        config(1, 8).max_lifetime(Some(Duration::from_secs(2))),
        &fake,
    );
    let held = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_millis(2100)).await;
    settle().await;
    assert!(!fake.probe(0).closed.load(Ordering::SeqCst));
    tokio::time::advance(Duration::from_millis(2000)).await;
    settle().await;
    assert!(fake.probe(0).closed.load(Ordering::SeqCst));
    drop(held);
}

#[tokio::test(start_paused = true)]
async fn an_old_connection_drains_and_a_new_one_takes_over() {
    let fake = Fake::new();
    let pool = pool_with(
        config(1, 8).max_lifetime(Some(Duration::from_secs(60))),
        &fake,
    );
    let old = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    settle().await;
    // Past its lifetime: still open for its in-flight query, but taking
    // no new ones.
    assert_eq!(pool.stats().connections_open(), 1);
    let next = pool.acquire(deadline()).await.unwrap();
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
}

#[tokio::test(start_paused = true)]
async fn a_draining_connection_is_hard_closed_after_the_grace_period() {
    let fake = Fake::new();
    let pool = pool_with(
        config(1, 8).max_lifetime(Some(Duration::from_secs(60))),
        &fake,
    );
    let held = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    settle().await;
    assert!(!fake.probe(0).closed.load(Ordering::SeqCst));
    tokio::time::advance(Duration::from_secs(5)).await; // grace is 5 s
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
}

#[tokio::test(start_paused = true)]
async fn without_a_lifetime_a_connection_is_never_rotated() {
    let fake = Fake::new();
    let pool = pool_with(
        config(1, 8)
            .max_lifetime(None)
            .idle_timeout(Duration::from_secs(3600)),
        &fake,
    );
    let busy = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(3000)).await;
    settle().await;
    assert_eq!(pool.stats().connections_open(), 1);
    let again = pool.acquire(deadline()).await.unwrap();
    assert!(Arc::ptr_eq(again.conn(), busy.conn()));
    assert_eq!(pool.stats().closed_lifetime(), 0);
}

#[tokio::test(start_paused = true)]
async fn sweep_applies_the_policy_immediately() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8), &fake);
    pool.acquire(deadline()).await.unwrap().complete();
    fake.probe(0).alive_flag.store(false, Ordering::SeqCst);
    pool.sweep();
    assert_eq!(pool.stats().connections_open(), 0);
    assert_eq!(pool.stats().closed_error(), 1);
}

// ---- ownership ----------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn dropping_the_pool_closes_connections_and_ends_every_task() {
    let fake = Fake::new();
    let pool = pool_with(config(2, 8), &fake);
    let l1 = pool.acquire(deadline()).await.unwrap();
    let l2 = pool.acquire(deadline()).await.unwrap();
    drop((l1, l2));
    settle().await;
    assert!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
            >= 1,
        "the janitor is running"
    );
    let probe = fake.probe(0);
    assert!(!probe.closed.load(Ordering::SeqCst));
    drop(pool);
    settle().await;
    assert!(probe.closed.load(Ordering::SeqCst));
    assert_eq!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn connection_change_wakes_observers_after_releasing_pool_lock() {
    use std::task::{Context, Wake, Waker};

    struct LockProbe {
        shared: Weak<Shared<Fake, crate::executor::TokioSpawner>>,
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
    let pool = pool_with(config(1, 1), &fake);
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
    let lease = pool.acquire(deadline()).await.unwrap();
    assert!(listener.is_notified());
    assert!(probe.unlocked.load(Ordering::SeqCst));
    lease.complete();
}
