use super::*;
use super::super::recorder::Recorder;
use crate::observability::{ObservabilitySink, PoolEvent};

// ---- events -------------------------------------------------------------

fn observed(config: PoolConfig, fake: &Arc<Fake>) -> (Arc<Pool<Fake>>, Arc<Recorder>) {
    let recorder = Recorder::new();
    let sink: Arc<dyn ObservabilitySink> = recorder.clone();
    (pool_with(config.observability_sink(sink), fake), recorder)
}

/// Makes the recorder check, inside every callback, that the pool's state
/// lock is free (a callback under the lock could not take it).
fn check_lock_free(pool: &Pool<Fake>, recorder: &Recorder) {
    let weak = Arc::downgrade(&pool.shared);
    recorder.check_with(move || {
        weak.upgrade()
            .is_none_or(|shared| shared.state.try_lock().is_ok())
    });
}

#[tokio::test(start_paused = true)]
async fn an_opened_connection_is_reported_once_with_transport_and_server() {
    let fake = Fake::new();
    let (pool, recorder) = observed(config(1, 8), &fake);
    assert!(
        recorder.events().is_empty(),
        "nothing before the first query"
    );
    pool.acquire(deadline()).await.unwrap().complete();
    assert_eq!(
        recorder.events(),
        vec![PoolEvent::ConnectionOpened {
            transport: "tcp",
            server: "192.0.2.1:53".to_string(),
        }]
    );
    // Negative control: reusing the connection opens nothing.
    pool.acquire(deadline()).await.unwrap().complete();
    pool.acquire(deadline()).await.unwrap().complete();
    assert_eq!(recorder.opened(), 1);
    assert!(recorder.closed().is_empty());
    assert_eq!(recorder.retried(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_failed_connect_is_not_reported_as_opened() {
    let fake = Fake::new();
    fake.fail.store(true, Ordering::SeqCst);
    let (pool, recorder) = observed(config(1, 8), &fake);
    assert!(pool.acquire(deadline()).await.is_err());
    assert!(recorder.events().is_empty(), "{:?}", recorder.events());
}

#[tokio::test(start_paused = true)]
async fn an_idle_close_is_reported_as_idle() {
    let fake = Fake::new();
    let (pool, recorder) = observed(config(1, 8).idle_timeout(Duration::from_secs(20)), &fake);
    pool.acquire(deadline()).await.unwrap().complete();
    settle().await;
    tokio::time::advance(Duration::from_secs(19)).await;
    settle().await;
    assert!(
        recorder.closed().is_empty(),
        "still inside the idle timeout"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    assert_eq!(recorder.closed(), vec![PoolCloseReason::Idle]);
    assert_eq!(recorder.opened(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_rotated_connection_is_reported_as_lifetime() {
    let fake = Fake::new();
    let (pool, recorder) = observed(
        config(1, 8).max_lifetime(Some(Duration::from_secs(60))),
        &fake,
    );
    let old = pool.acquire(deadline()).await.unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    settle().await;
    assert!(recorder.closed().is_empty(), "still draining");
    let next = pool.acquire(deadline()).await.unwrap();
    drop(old);
    assert_eq!(recorder.closed(), vec![PoolCloseReason::Lifetime]);
    assert_eq!(recorder.opened(), 2);
    drop(next);
}

#[tokio::test(start_paused = true)]
async fn a_failed_connection_is_reported_as_error_or_peer_closed() {
    let fake = Fake::new();
    let (pool, recorder) = observed(config(1, 8), &fake);
    let lease = pool.acquire(deadline()).await.unwrap();
    lease.mark_dead();
    lease.mark_dead(); // idempotent: reported once
    assert_eq!(recorder.closed(), vec![PoolCloseReason::Error]);
    drop(lease);

    // The connector says the peer ended the next one.
    let lease = pool.acquire(deadline()).await.unwrap();
    fake.probe(1).peer_closed_flag.store(true, Ordering::SeqCst);
    fake.probe(1).alive_flag.store(false, Ordering::SeqCst);
    pool.sweep();
    assert_eq!(
        recorder.closed(),
        vec![PoolCloseReason::Error, PoolCloseReason::PeerClosed]
    );
    drop(lease);

    // Half-open detection is an error, not a peer close.
    let lease = pool.acquire(deadline()).await.unwrap();
    lease.note_timeout();
    lease.note_timeout();
    assert_eq!(recorder.closed().len(), 2);
    assert!(lease.note_timeout());
    assert_eq!(recorder.closed().len(), 3);
    assert_eq!(recorder.closed()[2], PoolCloseReason::Error);
}

#[tokio::test(start_paused = true)]
async fn dropping_the_pool_reports_a_shutdown_for_every_open_connection() {
    let fake = Fake::new();
    let (pool, recorder) = observed(config(2, 1), &fake);
    let a = pool.acquire(deadline()).await.unwrap();
    let b = pool.acquire(deadline()).await.unwrap();
    drop((a, b));
    assert_eq!(recorder.opened(), 2);
    assert!(recorder.closed().is_empty());
    drop(pool);
    settle().await;
    assert_eq!(
        recorder.closed(),
        vec![PoolCloseReason::Shutdown, PoolCloseReason::Shutdown]
    );
}

#[tokio::test(start_paused = true)]
async fn a_retry_is_reported_and_only_a_retry() {
    let fake = Fake::new();
    let (pool, recorder) = observed(config(1, 8), &fake);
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
}

#[tokio::test(start_paused = true)]
async fn the_sink_is_called_outside_the_state_lock() {
    let fake = Fake::new();
    let (pool, recorder) = observed(config(1, 8).idle_timeout(Duration::from_secs(20)), &fake);
    check_lock_free(&pool, &recorder);
    let lease = pool.acquire(deadline()).await.unwrap(); // opened
    pool.record_retry(); // retried
    lease.mark_dead(); // closed (error)
    drop(lease);
    pool.acquire(deadline()).await.unwrap().complete(); // opened
    settle().await;
    tokio::time::advance(Duration::from_secs(21)).await; // closed (idle)
    settle().await;
    let checked = recorder.checked();
    assert_eq!(checked.len(), recorder.events().len());
    assert!(checked.len() >= 5, "{:?}", recorder.events());
    assert!(checked.iter().all(|free| *free), "{checked:?}");
}

#[tokio::test(start_paused = true)]
async fn a_panicking_sink_changes_nothing() {
    let fake = Fake::new();
    let recorder = Recorder::panicking();
    let sink: Arc<dyn ObservabilitySink> = recorder.clone();
    let pool = pool_with(config(1, 8).observability_sink(sink), &fake);
    let lease = pool.acquire(deadline()).await.unwrap();
    lease.complete();
    pool.record_retry();
    let again = pool.acquire(deadline()).await.unwrap();
    again.mark_dead();
    drop(again);
    // Every event still reached the sink, and the pool kept working.
    assert_eq!(recorder.opened(), 1);
    assert_eq!(recorder.retried(), 1);
    assert_eq!(recorder.closed(), vec![PoolCloseReason::Error]);
    let stats = pool.stats();
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.closed_error(), 1);
    assert_eq!(stats.in_flight(), 0);
    pool.acquire(deadline()).await.unwrap().complete();
    assert_eq!(recorder.opened(), 2);
    assert_eq!(permits(&pool), 8);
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
