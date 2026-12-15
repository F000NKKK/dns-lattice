use super::super::recorder::Recorder;
use super::*;
use crate::observability::{ObservabilitySink, PoolEvent};

// ---- events -------------------------------------------------------------

fn observed(
    runtime: &ManualExecutor,
    config: PoolConfig,
    fake: &Arc<Fake>,
) -> (Arc<TestPool<Fake>>, Arc<Recorder>) {
    let recorder = Recorder::new();
    let sink: Arc<dyn ObservabilitySink> = recorder.clone();
    (
        pool_with(runtime, config.observability_sink(sink), fake),
        recorder,
    )
}

/// Makes the recorder check, inside every callback, that the pool's state
/// lock is free (a callback under the lock could not take it).
fn check_lock_free(pool: &TestPool<Fake>, recorder: &Recorder) {
    let weak = Arc::downgrade(&pool.shared);
    recorder.check_with(move || {
        weak.upgrade()
            .is_none_or(|shared| shared.state.try_lock().is_ok())
    });
}

#[test]
fn an_opened_connection_is_reported_once_with_transport_and_server() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let (pool, recorder) = observed(&runtime, config(1, 8), &fake);
        assert!(
            recorder.events().is_empty(),
            "nothing before the first query"
        );
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        assert_eq!(
            recorder.events(),
            vec![PoolEvent::ConnectionOpened {
                transport: "tcp",
                server: "192.0.2.1:53".to_string(),
            }]
        );
        // Negative control: reusing the connection opens nothing.
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        pool.acquire(deadline(&pool)).await.unwrap().complete();
        assert_eq!(recorder.opened(), 1);
        assert!(recorder.closed().is_empty());
        assert_eq!(recorder.retried(), 0);
    });
}

#[test]
fn a_failed_connect_is_not_reported_as_opened() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        fake.fail.store(true, Ordering::SeqCst);
        let (pool, recorder) = observed(&runtime, config(1, 8), &fake);
        assert!(pool.acquire(deadline(&pool)).await.is_err());
        assert!(recorder.events().is_empty(), "{:?}", recorder.events());
    });
}

#[test]
fn a_failed_connection_is_reported_as_error_or_peer_closed() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let (pool, recorder) = observed(&runtime, config(1, 8), &fake);
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        lease.mark_dead();
        lease.mark_dead(); // idempotent: reported once
        assert_eq!(recorder.closed(), vec![PoolCloseReason::Error]);
        drop(lease);

        // The connector says the peer ended the next one.
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        fake.probe(1).peer_closed_flag.store(true, Ordering::SeqCst);
        fake.probe(1).alive_flag.store(false, Ordering::SeqCst);
        pool.sweep();
        assert_eq!(
            recorder.closed(),
            vec![PoolCloseReason::Error, PoolCloseReason::PeerClosed]
        );
        drop(lease);

        // Half-open detection is an error, not a peer close.
        let lease = pool.acquire(deadline(&pool)).await.unwrap();
        lease.note_timeout();
        lease.note_timeout();
        assert_eq!(recorder.closed().len(), 2);
        assert!(lease.note_timeout());
        assert_eq!(recorder.closed().len(), 3);
        assert_eq!(recorder.closed()[2], PoolCloseReason::Error);
    });
}

#[test]
fn dropping_the_pool_reports_a_shutdown_for_every_open_connection() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let (pool, recorder) = observed(&runtime, config(2, 1), &fake);
        let a = pool.acquire(deadline(&pool)).await.unwrap();
        let b = pool.acquire(deadline(&pool)).await.unwrap();
        drop((a, b));
        assert_eq!(recorder.opened(), 2);
        assert!(recorder.closed().is_empty());
        drop(pool);
        settle().await;
        assert_eq!(
            recorder.closed(),
            vec![PoolCloseReason::Shutdown, PoolCloseReason::Shutdown]
        );
    });
}

#[test]
fn a_retry_is_reported_and_only_a_retry() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let (pool, recorder) = observed(&runtime, config(1, 8), &fake);
        assert_eq!(recorder.retried(), 0);
        pool.record_retry();
        assert_eq!(
            recorder.events(),
            vec![PoolEvent::QueryRetried {
                transport: "tcp",
                server: "192.0.2.1:53".to_string(),
            }]
        );
        assert_eq!(pool.stats().retries(), 1);
    });
}

#[test]
fn the_sink_is_called_outside_the_state_lock() {
    crate::test_runtime::run_with(|handle| async move {
        let runtime = ManualExecutor::new(handle);
        let fake = Fake::new();
        let (pool, recorder) = observed(
            &runtime,
            config(1, 8).idle_timeout(Duration::from_secs(20)),
            &fake,
        );
        check_lock_free(&pool, &recorder);
        let lease = pool.acquire(deadline(&pool)).await.unwrap(); // opened
        pool.record_retry(); // retried
        lease.mark_dead(); // closed (error)
        drop(lease);
        pool.acquire(deadline(&pool)).await.unwrap().complete(); // opened
        settle().await;
        runtime.advance(Duration::from_secs(21)); // closed (idle)
        settle().await;
        let checked = recorder.checked();
        assert_eq!(checked.len(), recorder.events().len());
        assert!(checked.len() >= 5, "{:?}", recorder.events());
        assert!(checked.iter().all(|free| *free), "{checked:?}");
    });
}

#[test]
fn the_config_debug_hides_the_sink_and_clones_share_it() {
    let recorder = Recorder::new();
    let sink: Arc<dyn ObservabilitySink> = recorder;
    let config = PoolConfig::new().observability_sink(sink);
    let text = format!("{config:?}");
    assert!(text.contains("observability_sink: true"), "{text}");
    assert!(format!("{:?}", PoolConfig::new()).contains("observability_sink: false"));
    assert!(Arc::ptr_eq(
        config.sink.as_ref().unwrap(),
        config.clone().sink.as_ref().unwrap()
    ));
    // The builders keep the sink.
    assert!(config.clone().max_connections(2).sink.is_some());
    assert!(config.idle_timeout(Duration::from_secs(5)).sink.is_some());
}
