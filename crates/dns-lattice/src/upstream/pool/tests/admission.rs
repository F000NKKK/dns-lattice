use super::*;

// ---- admission --------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn admission_bounds_leases_and_is_fifo() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 2), &fake);
    let l1 = pool.acquire(deadline()).await.unwrap();
    let l2 = pool.acquire(deadline()).await.unwrap();
    assert_eq!(pool.stats().in_flight(), 2);
    assert_eq!(permits(&pool), 0);

    let order = Arc::new(Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    for i in 0..3_usize {
        let pool = Arc::clone(&pool);
        let order = Arc::clone(&order);
        tasks.push(tokio::spawn(async move {
            let lease = pool.acquire(deadline()).await.unwrap();
            lock(&order).push(i);
            drop(lease);
        }));
        settle().await;
    }
    assert!(lock(&order).is_empty(), "no waiter may pass the bound");
    // The first call waited for the connect, the three above for a slot.
    assert_eq!(pool.stats().queued(), 4);
    assert_eq!(pool.stats().in_flight(), 2);

    drop(l1);
    drop(l2);
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(*lock(&order), vec![0, 1, 2]);
    assert_eq!(pool.stats().in_flight(), 0);
    assert_eq!(permits(&pool), 2);
    assert_eq!(fake.connects(), 1);
}

#[tokio::test(start_paused = true)]
async fn admission_times_out_at_the_deadline() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 1), &fake);
    let held = pool.acquire(deadline()).await.unwrap();
    let err = pool
        .acquire(LegacyClock.now() + Duration::from_secs(5))
        .await
        .err()
        .unwrap();
    assert_eq!(err, Error::Timeout);
    // The first call waited for the connect, the second for a slot.
    assert_eq!(pool.stats().queued(), 2);
    assert_eq!(permits(&pool), 0);
    drop(held);
    assert_eq!(permits(&pool), 1);
    assert!(pool.acquire(deadline()).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn capacity_is_never_exceeded_at_the_clamps() {
    let fake = Fake::new();
    let pool = pool_with(config(4, 8), &fake);
    let mut leases = Vec::new();
    for _ in 0..32 {
        leases.push(pool.acquire(deadline()).await.unwrap());
        settle().await;
        let stats = pool.stats();
        assert!(stats.connections_open() <= 4);
        assert!(stats.in_flight() <= 32);
    }
    assert_eq!(pool.stats().in_flight(), 32);
    assert_eq!(pool.stats().connections_open(), 4);
    assert_eq!(fake.connects(), 4);
    assert_eq!(permits(&pool), 0);
    let err = pool
        .acquire(LegacyClock.now() + Duration::from_secs(1))
        .await
        .err()
        .unwrap();
    assert_eq!(err, Error::Timeout);
    assert_eq!(fake.connects(), 4);
}

// ---- connect de-duplication -------------------------------------------

#[tokio::test(start_paused = true)]
async fn waiters_share_one_connect() {
    let fake = Fake::gated();
    let pool = pool_with(config(1, 64), &fake);
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let pool = Arc::clone(&pool);
        tasks.push(tokio::spawn(async move { pool.acquire(deadline()).await }));
    }
    settle().await;
    assert_eq!(fake.connects(), 1, "ten waiters, one connect");
    assert_eq!(pool.stats().in_flight(), 0);
    fake.open_gate(1);
    let mut leases = Vec::new();
    for task in tasks {
        leases.push(task.await.unwrap().unwrap());
    }
    assert_eq!(fake.connects(), 1);
    let stats = pool.stats();
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.in_flight(), 10);
    assert_eq!(stats.queries(), 10);
    assert_eq!(stats.queued(), 10);
    assert!(
        leases
            .iter()
            .all(|l| Arc::ptr_eq(l.conn(), leases[0].conn()))
    );
}

#[tokio::test(start_paused = true)]
async fn connect_failure_fans_out_to_every_waiter() {
    let fake = Fake::gated();
    fake.fail.store(true, Ordering::SeqCst);
    let pool = pool_with(config(1, 64), &fake);
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let pool = Arc::clone(&pool);
        tasks.push(tokio::spawn(async move { pool.acquire(deadline()).await }));
    }
    settle().await;
    fake.open_gate(1);
    for task in tasks {
        let err = task.await.unwrap().err().unwrap();
        assert_eq!(err, Error::Transport("connect refused".to_string()));
    }
    assert_eq!(fake.connects(), 1, "one attempt for the whole round");
    assert_eq!(pool.stats().connections_open(), 0);
    assert_eq!(pool.stats().in_flight(), 0);
    assert_eq!(permits(&pool), 64);

    // The next round tries again and can succeed.
    fake.fail.store(false, Ordering::SeqCst);
    fake.open_gate(1);
    assert!(pool.acquire(deadline()).await.is_ok());
    assert_eq!(fake.connects(), 2);
}

#[tokio::test(start_paused = true)]
async fn connect_wait_respects_the_deadline_and_the_connect_survives() {
    let fake = Fake::gated();
    let pool = pool_with(config(1, 4), &fake);
    let err = pool
        .acquire(LegacyClock.now() + Duration::from_secs(2))
        .await
        .err()
        .unwrap();
    assert_eq!(err, Error::Timeout);
    assert_eq!(permits(&pool), 4);
    assert_eq!(fake.connects(), 1);
    // The connect keeps running without its caller and its connection is
    // kept for the next one.
    fake.open_gate(1);
    let lease = pool.acquire(deadline()).await.unwrap();
    assert_eq!(fake.connects(), 1);
    assert_eq!(pool.stats().connections_opened(), 1);
    drop(lease);
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_waiter_does_not_disturb_the_others() {
    let fake = Fake::gated();
    let pool = pool_with(config(1, 4), &fake);
    let a = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { pool.acquire(deadline()).await.map(|_| ()) })
    };
    settle().await;
    let b = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { pool.acquire(deadline()).await })
    };
    settle().await;
    a.abort();
    assert!(a.await.unwrap_err().is_cancelled());
    assert_eq!(
        permits(&pool),
        3,
        "the cancelled waiter released its permit"
    );
    fake.open_gate(1);
    let lease = b.await.unwrap().unwrap();
    assert_eq!(fake.connects(), 1);
    assert_eq!(pool.stats().in_flight(), 1);
    drop(lease);
    assert_eq!(permits(&pool), 4);
}

#[tokio::test(start_paused = true)]
async fn cancelling_the_connect_leader_does_not_strand_followers() {
    let fake = Fake::gated();
    let pool = pool_with(config(1, 4), &fake);
    let leader = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { pool.acquire(deadline()).await.map(|_| ()) })
    };
    settle().await;
    let follower = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { pool.acquire(deadline()).await })
    };
    settle().await;
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    settle().await;
    assert_eq!(fake.connects(), 1, "the connect outlives the leader");
    fake.open_gate(1);
    let lease = follower.await.unwrap().unwrap();
    assert_eq!(fake.connects(), 1);
    drop(lease);
}

#[tokio::test(start_paused = true)]
async fn dropping_the_pool_cancels_a_connect_in_progress() {
    let fake = Fake::new();
    fake.hang.store(true, Ordering::SeqCst);
    let pool = pool_with(config(1, 4), &fake);
    let waiter = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { pool.acquire(deadline()).await.map(|_| ()) })
    };
    settle().await;
    assert_eq!(fake.connects(), 1);
    assert!(!fake.dropped_connect.load(Ordering::SeqCst));
    waiter.abort();
    let _ = waiter.await;
    drop(pool);
    settle().await;
    assert!(
        fake.dropped_connect.load(Ordering::SeqCst),
        "the connect task is aborted with the pool"
    );
    assert_eq!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        0
    );
}

// ---- choice and scaling -----------------------------------------------

#[tokio::test(start_paused = true)]
async fn scales_out_above_the_threshold_without_blocking_the_caller() {
    let fake = Fake::new();
    // Threshold is max(1, 8 / 4) = 2.
    let pool = pool_with(config(4, 8), &fake);
    let l1 = pool.acquire(deadline()).await.unwrap();
    let l2 = pool.acquire(deadline()).await.unwrap();
    assert_eq!(fake.connects(), 1, "below the threshold: no scale-up");
    let l3 = pool.acquire(deadline()).await.unwrap();
    assert!(
        Arc::ptr_eq(l3.conn(), l1.conn()),
        "the caller that triggers scale-up does not wait for it"
    );
    settle().await;
    assert_eq!(fake.connects(), 2);
    let l4 = pool.acquire(deadline()).await.unwrap();
    assert!(!Arc::ptr_eq(l4.conn(), l1.conn()), "least loaded wins");
    assert_eq!(pool.stats().connections_open(), 2);
    drop((l1, l2, l3, l4));
}

#[tokio::test(start_paused = true)]
async fn a_failed_scale_up_backs_off() {
    let fake = Fake::new();
    // Threshold is max(1, 4 / 4) = 1.
    let pool = pool_with(config(2, 4), &fake);
    let l1 = pool.acquire(deadline()).await.unwrap();
    fake.fail.store(true, Ordering::SeqCst);
    let l2 = pool.acquire(deadline()).await.unwrap();
    settle().await;
    assert_eq!(fake.connects(), 2, "the scale-up attempt failed");
    let l3 = pool.acquire(deadline()).await.unwrap();
    settle().await;
    assert_eq!(fake.connects(), 2, "no new attempt inside the backoff");
    tokio::time::advance(SCALE_RETRY_BACKOFF + Duration::from_millis(1)).await;
    fake.fail.store(false, Ordering::SeqCst);
    let l4 = pool.acquire(deadline()).await.unwrap();
    settle().await;
    assert_eq!(fake.connects(), 3);
    assert_eq!(pool.stats().connections_open(), 2);
    drop((l1, l2, l3, l4));
}

#[tokio::test(start_paused = true)]
async fn one_in_flight_per_connection_opens_up_to_the_connection_limit() {
    let fake = Fake::new();
    let pool = pool_with(config(3, 1), &fake);
    let mut leases = Vec::new();
    for _ in 0..3 {
        leases.push(pool.acquire(deadline()).await.unwrap());
    }
    assert_eq!(pool.stats().connections_open(), 3);
    assert_eq!(fake.connects(), 3);
    let err = pool
        .acquire(LegacyClock.now() + Duration::from_secs(1))
        .await
        .err()
        .unwrap();
    assert_eq!(err, Error::Timeout);
}

// ---- failure and reuse bookkeeping -------------------------------------

#[tokio::test(start_paused = true)]
async fn reuse_is_counted_after_a_completed_query() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8), &fake);
    let first = pool.acquire(deadline()).await.unwrap();
    assert!(!first.is_reused());
    first.complete();
    let second = pool.acquire(deadline()).await.unwrap();
    assert!(second.is_reused());
    let stats = pool.stats();
    assert_eq!(stats.queries(), 2);
    assert_eq!(stats.reused_queries(), 1);
    assert_eq!(stats.connections_opened(), 1);
    drop(second);
    // A lease dropped without completing does not count as an answer.
    let third = pool.acquire(deadline()).await.unwrap();
    assert!(
        third.is_reused(),
        "the connection still has its first answer"
    );
}

#[tokio::test(start_paused = true)]
async fn a_dead_connection_is_replaced() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8), &fake);
    let lease = pool.acquire(deadline()).await.unwrap();
    lease.mark_dead();
    lease.mark_dead(); // idempotent
    let stats = pool.stats();
    assert_eq!(stats.closed_error(), 1);
    assert_eq!(stats.connections_open(), 0);
    assert!(fake.probe(0).closed.load(Ordering::SeqCst));
    let next = pool.acquire(deadline()).await.unwrap();
    assert!(!Arc::ptr_eq(next.conn(), lease.conn()));
    assert_eq!(fake.connects(), 2);
    // The old lease still releases cleanly.
    drop(lease);
    assert_eq!(pool.stats().in_flight(), 1);
    drop(next);
    assert_eq!(pool.stats().in_flight(), 0);
    assert_eq!(permits(&pool), 8);
}

#[tokio::test(start_paused = true)]
async fn a_connection_reported_dead_by_the_connector_is_dropped_at_selection() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8), &fake);
    drop(pool.acquire(deadline()).await.unwrap());
    fake.probe(0).alive_flag.store(false, Ordering::SeqCst);
    let next = pool.acquire(deadline()).await.unwrap();
    assert_eq!(fake.connects(), 2);
    let stats = pool.stats();
    assert_eq!(stats.closed_error(), 1);
    assert_eq!(stats.connections_open(), 1);
    assert!(fake.probe(0).closed.load(Ordering::SeqCst));
    drop(next);
}

#[tokio::test(start_paused = true)]
async fn three_consecutive_timeouts_retire_the_connection() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 8), &fake);
    let lease = pool.acquire(deadline()).await.unwrap();
    assert!(!lease.note_timeout());
    assert!(!lease.note_timeout());
    // A success in between resets the streak.
    let other = pool.acquire(deadline()).await.unwrap();
    other.complete();
    assert!(!lease.note_timeout());
    assert!(!lease.note_timeout());
    assert!(lease.note_timeout(), "third in a row is the last straw");
    assert_eq!(pool.stats().closed_error(), 1);
    assert_eq!(pool.stats().connections_open(), 0);
    assert!(!lease.note_timeout(), "already retired");
}

#[tokio::test(start_paused = true)]
async fn retry_and_unsolicited_counters() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 1), &fake);
    pool.record_retry();
    pool.record_retry();
    // A connection's tasks report through the hooks the connector got.
    pool.acquire(deadline()).await.unwrap().complete();
    lock(&fake.hooks)[0].record_unsolicited();
    assert_eq!(pool.stats().retries(), 2);
    assert_eq!(pool.stats().unsolicited(), 1);
}

#[tokio::test(start_paused = true)]
async fn expired_deadlines_do_not_start_connect_or_consume_permit() {
    let fake = Fake::new();
    let pool = pool_with(config(1, 1), &fake);
    assert!(matches!(
        pool.acquire(LegacyClock.now()).await,
        Err(Error::Timeout)
    ));
    assert!(matches!(
        pool.acquire_fresh(tokio::time::Instant::now()).await,
        Err(Error::Timeout)
    ));
    settle().await;
    assert_eq!(fake.connects(), 0);
    assert_eq!(permits(&pool), 1);
    assert_eq!(pool.stats().in_flight(), 0);
}
