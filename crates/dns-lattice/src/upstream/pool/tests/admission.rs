use super::*;

// ---- admission --------------------------------------------------------

#[test]
fn admission_bounds_leases_and_is_fifo() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 2), &fake);
        let l1 = pool.acquire(deadline(&pool)).await.unwrap();
        let l2 = pool.acquire(deadline(&pool)).await.unwrap();
        assert_eq!(pool.stats().in_flight(), 2);
        assert_eq!(permits(&pool), 0);

        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..3_usize {
            let pool = Arc::clone(&pool);
            let order = Arc::clone(&order);
            tasks.push(spawn(&runtime, async move {
                let lease = pool.acquire(deadline(&pool)).await.unwrap();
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
            task.join().await.unwrap();
        }
        assert_eq!(*lock(&order), vec![0, 1, 2]);
        assert_eq!(pool.stats().in_flight(), 0);
        assert_eq!(permits(&pool), 2);
        assert_eq!(fake.connects(), 1);
    });
}

#[test]
fn admission_times_out_at_the_deadline() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 1), &fake);
        let held = pool.acquire(deadline(&pool)).await.unwrap();
        let timeout = Duration::from_secs(5);
        let err = at_deadline(&runtime, timeout, pool.acquire(runtime.now() + timeout))
            .await
            .err()
            .unwrap();
        assert_eq!(err, Error::Timeout);
        // The first call waited for the connect, the second for a slot.
        assert_eq!(pool.stats().queued(), 2);
        assert_eq!(permits(&pool), 0);
        drop(held);
        assert_eq!(permits(&pool), 1);
        assert!(pool.acquire(deadline(&pool)).await.is_ok());
    });
}

#[test]
fn capacity_is_never_exceeded_at_the_clamps() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(4, 8), &fake);
        let mut leases = Vec::new();
        for _ in 0..32 {
            leases.push(pool.acquire(deadline(&pool)).await.unwrap());
            settle().await;
            let stats = pool.stats();
            assert!(stats.connections_open() <= 4);
            assert!(stats.in_flight() <= 32);
        }
        assert_eq!(pool.stats().in_flight(), 32);
        assert_eq!(pool.stats().connections_open(), 4);
        assert_eq!(fake.connects(), 4);
        assert_eq!(permits(&pool), 0);
        let timeout = Duration::from_secs(1);
        let err = at_deadline(&runtime, timeout, pool.acquire(runtime.now() + timeout))
            .await
            .err()
            .unwrap();
        assert_eq!(err, Error::Timeout);
        assert_eq!(fake.connects(), 4);
    });
}

// ---- connect de-duplication -------------------------------------------

#[test]
fn waiters_share_one_connect() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::gated();
        let pool = pool_with(&runtime, config(1, 64), &fake);
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let pool = Arc::clone(&pool);
            tasks.push(spawn(&runtime, async move {
                pool.acquire(deadline(&pool)).await
            }));
        }
        settle().await;
        assert_eq!(fake.connects(), 1, "ten waiters, one connect");
        assert_eq!(pool.stats().in_flight(), 0);
        fake.open_gate(1);
        let mut leases = Vec::new();
        for task in tasks {
            leases.push(task.join().await.unwrap().unwrap());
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
    });
}

#[test]
fn connect_failure_fans_out_to_every_waiter() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::gated();
        fake.fail.store(true, Ordering::SeqCst);
        let pool = pool_with(&runtime, config(1, 64), &fake);
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let pool = Arc::clone(&pool);
            tasks.push(spawn(&runtime, async move {
                pool.acquire(deadline(&pool)).await
            }));
        }
        settle().await;
        fake.open_gate(1);
        for task in tasks {
            let err = task.join().await.unwrap().err().unwrap();
            assert_eq!(err, Error::Transport("connect refused".to_string()));
        }
        assert_eq!(fake.connects(), 1, "one attempt for the whole round");
        assert_eq!(pool.stats().connections_open(), 0);
        assert_eq!(pool.stats().in_flight(), 0);
        assert_eq!(permits(&pool), 64);

        // The next round tries again and can succeed.
        fake.fail.store(false, Ordering::SeqCst);
        fake.open_gate(1);
        assert!(pool.acquire(deadline(&pool)).await.is_ok());
        assert_eq!(fake.connects(), 2);
    });
}

#[test]
fn connect_wait_respects_the_deadline_and_the_connect_survives() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::gated();
        let pool = pool_with(&runtime, config(1, 4), &fake);
        let timeout = Duration::from_secs(2);
        let err = at_deadline(&runtime, timeout, pool.acquire(runtime.now() + timeout))
            .await
            .err()
            .unwrap();
        assert_eq!(err, Error::Timeout);
        assert_eq!(permits(&pool), 4);
        assert_eq!(fake.connects(), 1);
        // The connect keeps running without its caller and its connection is
        // kept for the next one.
        fake.open_gate(1);
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        assert_eq!(fake.connects(), 1);
        assert_eq!(pool.stats().connections_opened(), 1);
        drop(lease);
    });
}

#[test]
fn cancelling_a_waiter_does_not_disturb_the_others() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::gated();
        let pool = pool_with(&runtime, config(1, 4), &fake);
        let a = {
            let pool = Arc::clone(&pool);
            spawn(&runtime, async move {
                pool.acquire(deadline(&pool)).await.map(|_| ())
            })
        };
        settle().await;
        let b = {
            let pool = Arc::clone(&pool);
            spawn(&runtime, async move { pool.acquire(deadline(&pool)).await })
        };
        settle().await;
        a.abort();
        assert!(a.join().await.is_err());
        assert_eq!(
            permits(&pool),
            3,
            "the cancelled waiter released its permit"
        );
        fake.open_gate(1);
        let lease = b.join().await.unwrap().unwrap();
        assert_eq!(fake.connects(), 1);
        assert_eq!(pool.stats().in_flight(), 1);
        drop(lease);
        assert_eq!(permits(&pool), 4);
    });
}

#[test]
fn cancelling_the_connect_leader_does_not_strand_followers() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::gated();
        let pool = pool_with(&runtime, config(1, 4), &fake);
        let leader = {
            let pool = Arc::clone(&pool);
            spawn(&runtime, async move {
                pool.acquire(deadline(&pool)).await.map(|_| ())
            })
        };
        settle().await;
        let follower = {
            let pool = Arc::clone(&pool);
            spawn(&runtime, async move { pool.acquire(deadline(&pool)).await })
        };
        settle().await;
        leader.abort();
        assert!(leader.join().await.is_err());
        settle().await;
        assert_eq!(fake.connects(), 1, "the connect outlives the leader");
        fake.open_gate(1);
        let lease = follower.join().await.unwrap().unwrap();
        assert_eq!(fake.connects(), 1);
        drop(lease);
    });
}

#[test]
fn dropping_the_pool_cancels_a_connect_in_progress() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        fake.hang.store(true, Ordering::SeqCst);
        let pool = pool_with(&runtime, config(1, 4), &fake);
        let waiter = {
            let pool = Arc::clone(&pool);
            spawn(&runtime, async move {
                pool.acquire(deadline(&pool)).await.map(|_| ())
            })
        };
        settle().await;
        assert_eq!(fake.connects(), 1);
        assert!(!fake.dropped_connect.load(Ordering::SeqCst));
        waiter.abort();
        let _ = waiter.join().await;
        drop(pool);
        settle().await;
        assert!(
            fake.dropped_connect.load(Ordering::SeqCst),
            "the connect task is aborted with the pool"
        );
        assert_eq!(runtime.task_count(), 0);
    });
}

// ---- choice and scaling -----------------------------------------------

#[test]
fn scales_out_above_the_threshold_without_blocking_the_caller() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        // Threshold is max(1, 8 / 4) = 2.
        let pool = pool_with(&runtime, config(4, 8), &fake);
        let l1 = pool.acquire(deadline(&pool)).await.unwrap();
        let l2 = pool.acquire(deadline(&pool)).await.unwrap();
        assert_eq!(fake.connects(), 1, "below the threshold: no scale-up");
        let l3 = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(
            Arc::ptr_eq(l3.conn(), l1.conn()),
            "the caller that triggers scale-up does not wait for it"
        );
        settle().await;
        assert_eq!(fake.connects(), 2);
        let l4 = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(!Arc::ptr_eq(l4.conn(), l1.conn()), "least loaded wins");
        assert_eq!(pool.stats().connections_open(), 2);
        drop((l1, l2, l3, l4));
    });
}

#[test]
fn a_failed_scale_up_backs_off() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        // Threshold is max(1, 4 / 4) = 1.
        let pool = pool_with(&runtime, config(2, 4), &fake);
        let l1 = pool.acquire(deadline(&pool)).await.unwrap();
        fake.fail.store(true, Ordering::SeqCst);
        let l2 = pool.acquire(deadline(&pool)).await.unwrap();
        settle().await;
        assert_eq!(fake.connects(), 2, "the scale-up attempt failed");
        let l3 = pool.acquire(deadline(&pool)).await.unwrap();
        settle().await;
        assert_eq!(fake.connects(), 2, "no new attempt inside the backoff");
        runtime.advance(SCALE_RETRY_BACKOFF + Duration::from_millis(1));
        fake.fail.store(false, Ordering::SeqCst);
        let l4 = pool.acquire(deadline(&pool)).await.unwrap();
        settle().await;
        assert_eq!(fake.connects(), 3);
        assert_eq!(pool.stats().connections_open(), 2);
        drop((l1, l2, l3, l4));
    });
}

#[test]
fn one_in_flight_per_connection_opens_up_to_the_connection_limit() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(3, 1), &fake);
        let mut leases = Vec::new();
        for _ in 0..3 {
            leases.push(pool.acquire(deadline(&pool)).await.unwrap());
        }
        assert_eq!(pool.stats().connections_open(), 3);
        assert_eq!(fake.connects(), 3);
        let timeout = Duration::from_secs(1);
        let err = at_deadline(&runtime, timeout, pool.acquire(runtime.now() + timeout))
            .await
            .err()
            .unwrap();
        assert_eq!(err, Error::Timeout);
    });
}

// ---- failure and reuse bookkeeping -------------------------------------

#[test]
fn reuse_is_counted_after_a_completed_query() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 8), &fake);
        let first = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(!first.is_reused());
        first.complete();
        let second = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(second.is_reused());
        let stats = pool.stats();
        assert_eq!(stats.queries(), 2);
        assert_eq!(stats.reused_queries(), 1);
        assert_eq!(stats.connections_opened(), 1);
        drop(second);
        // A lease dropped without completing does not count as an answer.
        let third = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(
            third.is_reused(),
            "the connection still has its first answer"
        );
    });
}

#[test]
fn a_dead_connection_is_replaced() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 8), &fake);
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        lease.mark_dead();
        lease.mark_dead(); // idempotent
        let stats = pool.stats();
        assert_eq!(stats.closed_error(), 1);
        assert_eq!(stats.connections_open(), 0);
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
        let next = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(!Arc::ptr_eq(next.conn(), lease.conn()));
        assert_eq!(fake.connects(), 2);
        // The old lease still releases cleanly.
        drop(lease);
        assert_eq!(pool.stats().in_flight(), 1);
        drop(next);
        assert_eq!(pool.stats().in_flight(), 0);
        assert_eq!(permits(&pool), 8);
    });
}

#[test]
fn a_connection_reported_dead_by_the_connector_is_dropped_at_selection() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 8), &fake);
        drop(pool.acquire(deadline(&pool)).await.unwrap());
        fake.probe(0).alive_flag.store(false, Ordering::SeqCst);
        let next = pool.acquire(deadline(&pool)).await.unwrap();
        assert_eq!(fake.connects(), 2);
        let stats = pool.stats();
        assert_eq!(stats.closed_error(), 1);
        assert_eq!(stats.connections_open(), 1);
        assert!(fake.probe(0).closed.load(Ordering::SeqCst));
        drop(next);
    });
}

#[test]
fn three_consecutive_timeouts_retire_the_connection() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 8), &fake);
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        assert!(!lease.note_timeout());
        assert!(!lease.note_timeout());
        // A success in between resets the streak.
        let other = pool.acquire(deadline(&pool)).await.unwrap();
        other.complete();
        assert!(!lease.note_timeout());
        assert!(!lease.note_timeout());
        assert!(lease.note_timeout(), "third in a row is the last straw");
        assert_eq!(pool.stats().closed_error(), 1);
        assert_eq!(pool.stats().connections_open(), 0);
        assert!(!lease.note_timeout(), "already retired");
    });
}

#[test]
fn retry_and_unsolicited_counters() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 1), &fake);
        pool.record_retry();
        pool.record_retry();
        // A connection's tasks report through the hooks the connector got.
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        lock(&fake.hooks)[0].record_unsolicited();
        assert_eq!(pool.stats().retries(), 2);
        assert_eq!(pool.stats().unsolicited(), 1);
    });
}

#[test]
fn expired_deadlines_do_not_start_connect_or_consume_permit() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let pool = pool_with(&runtime, config(1, 1), &fake);
        assert!(matches!(
            pool.acquire(runtime.now()).await,
            Err(Error::Timeout)
        ));
        assert!(matches!(
            pool.acquire_fresh(runtime.now()).await,
            Err(Error::Timeout)
        ));
        settle().await;
        assert_eq!(fake.connects(), 0);
        assert_eq!(permits(&pool), 1);
        assert_eq!(pool.stats().in_flight(), 0);
    });
}
