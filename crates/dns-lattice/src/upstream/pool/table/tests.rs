use super::*;

// ---- pending table ----------------------------------------------------

fn table(capacity: usize, start: u16) -> PendingTable<&'static str> {
    PendingTable::with_start(capacity, Duration::from_secs(5), start)
}

#[test]
fn ids_are_unique_and_sequential_from_the_start() {
    let mut t = table(8, 100);
    let now = Instant::now();
    let ids: Vec<u16> = (0..8).map(|_| t.register("q", now).unwrap()).collect();
    assert_eq!(ids, (100..108).collect::<Vec<u16>>());
    assert_eq!(t.len(), 8);
    assert_eq!(t.pending_len(), 8);
}

#[test]
fn random_start_stays_inside_the_id_space_and_allocates_unique_ids() {
    for _ in 0..16 {
        let mut t = PendingTable::new(64, Duration::from_secs(5));
        let now = Instant::now();
        let ids: std::collections::HashSet<u16> =
            (0..64).map(|_| t.register((), now).unwrap()).collect();
        assert_eq!(ids.len(), 64);
    }
}

#[test]
fn ids_wrap_around_and_skip_reserved_ids() {
    let mut t = table(4, u16::MAX - 1);
    let now = Instant::now();
    assert_eq!(t.register("a", now), Ok(u16::MAX - 1));
    assert_eq!(t.register("b", now), Ok(u16::MAX));
    assert_eq!(t.register("c", now), Ok(0));
    assert_eq!(t.register("d", now), Ok(1));
    assert_eq!(t.register("e", now), Err("e"), "full of pending queries");
    // Put the counter back onto reserved ids: they are skipped.
    assert_eq!(t.take(u16::MAX), Taken::Pending("b"));
    t.next_id = u16::MAX - 1;
    assert_eq!(t.register("f", now), Ok(u16::MAX));
}

#[test]
fn a_full_table_refuses_new_queries_and_gives_the_value_back() {
    let mut t = table(2, 0);
    let now = Instant::now();
    t.register("a", now).unwrap();
    t.register("b", now).unwrap();
    assert_eq!(t.register("c", now), Err("c"));
    assert_eq!(t.len(), 2);
}

#[test]
fn orphan_if_leaves_a_slot_that_the_caller_does_not_own() {
    let mut t = table(8, 10);
    let now = Instant::now();
    let id = t.register("current", now).unwrap();
    // A guard from an earlier query that had the same id.
    assert_eq!(t.orphan_if(id, now, |v| *v == "earlier"), None);
    assert_eq!(t.pending_len(), 1, "the current query stays pending");
    assert_eq!(t.orphan_if(id, now, |v| *v == "current"), Some("current"));
    assert_eq!(t.pending_len(), 0);
    assert_eq!(t.take(id), Taken::Orphaned);
}

#[test]
fn take_distinguishes_pending_orphaned_and_unknown() {
    let mut t = table(8, 10);
    let now = Instant::now();
    let a = t.register("a", now).unwrap();
    let b = t.register("b", now).unwrap();
    assert_eq!(t.orphan(b, now), Some("b"));
    assert_eq!(t.orphan(b, now), None, "already orphaned");
    assert_eq!(t.orphan(99, now), None, "never registered");
    assert_eq!(t.pending_len(), 1);
    assert_eq!(t.len(), 2);
    assert_eq!(t.take(a), Taken::Pending("a"));
    assert_eq!(t.take(a), Taken::Unknown, "answered once");
    assert_eq!(
        t.take(b),
        Taken::Orphaned,
        "late answer to a cancelled query"
    );
    assert!(
        t.oldest.is_none() && t.newest.is_none(),
        "a consumed tombstone leaves the queue"
    );
    assert_eq!(t.take(b), Taken::Unknown, "the tombstone is consumed");
    assert!(t.is_empty());
}

#[test]
fn a_tombstoned_id_is_not_reused_until_the_counter_wraps_or_it_expires() {
    let mut t = table(4, 0);
    let now = Instant::now();
    let a = t.register("a", now).unwrap();
    assert_eq!(t.orphan(a, now), Some("a"));
    // Fill the rest and wrap the counter back onto the tombstone.
    t.next_id = a;
    let fresh = t.register("b", now).unwrap();
    assert_ne!(fresh, a, "the reserved id is skipped");
    // After the tombstone expires the id becomes allocatable again.
    t.next_id = a;
    assert_eq!(t.register("c", now + Duration::from_secs(6)), Ok(a));
}

#[test]
fn tombstones_are_swept_after_their_ttl() {
    let mut t = table(8, 0);
    let now = Instant::now();
    for _ in 0..3 {
        let id = t.register("q", now).unwrap();
        t.orphan(id, now);
    }
    assert_eq!(t.len(), 3);
    t.sweep(now + Duration::from_secs(4));
    assert_eq!(t.len(), 3, "not yet expired");
    let expiry = now + Duration::from_secs(5);
    t.sweep(expiry);
    assert_eq!(t.len(), 0);
    // Registration sweeps lazily too.
    let id = t.register("q", expiry).unwrap();
    t.orphan(id, expiry);
    t.register("r", expiry + Duration::from_secs(5)).unwrap();
    assert_eq!(t.len(), 1);
}

#[test]
fn a_full_table_evicts_the_oldest_tombstone_for_a_new_query() {
    let mut t = table(3, 0);
    let now = Instant::now();
    let a = t.register("a", now).unwrap();
    let b = t.register("b", now).unwrap();
    let c = t.register("c", now).unwrap();
    t.orphan(a, now);
    t.orphan(b, now);
    // Full (one pending, two tombstones): the oldest tombstone makes room.
    let d = t.register("d", now).unwrap();
    assert_eq!(t.len(), 3);
    assert_eq!(t.take(a), Taken::Unknown, "oldest tombstone was evicted");
    assert_eq!(t.take(b), Taken::Orphaned, "newer tombstone survives");
    assert_eq!(t.take(c), Taken::Pending("c"));
    assert_eq!(t.take(d), Taken::Pending("d"));
}

#[test]
fn a_consumed_tombstone_does_not_expire_a_newer_one_for_the_same_id() {
    let mut t = table(4, 7);
    let now = Instant::now();
    let id = t.register("a", now).unwrap();
    t.orphan(id, now);
    assert_eq!(t.take(id), Taken::Orphaned);
    // The same id again, orphaned later: its own tombstone must outlive
    // the expiry time of the first one.
    t.next_id = id;
    assert_eq!(t.register("b", now), Ok(id));
    let later = now + Duration::from_secs(3);
    t.orphan(id, later);
    // First expiry passed, but the newer reservation remains.
    t.sweep(later + Duration::from_secs(3));
    assert_eq!(t.take(id), Taken::Orphaned);
}

#[test]
fn drain_pending_returns_pending_values_and_clears_the_table() {
    let mut t = table(8, 0);
    let now = Instant::now();
    let a = t.register("a", now).unwrap();
    t.register("b", now).unwrap();
    t.orphan(a, now);
    let mut drained: Vec<_> = t.drain_pending().collect();
    drained.sort_unstable();
    assert_eq!(drained, vec!["b"]);
    assert!(t.is_empty());
    assert_eq!(t.take(a), Taken::Unknown);
}

#[test]
fn table_capacity_is_clamped_to_the_id_space() {
    let t: PendingTable<()> = PendingTable::with_start(usize::MAX, Duration::ZERO, 0);
    assert_eq!(t.capacity, 65_535);
    let t: PendingTable<()> = PendingTable::with_start(0, Duration::ZERO, 0);
    assert_eq!(t.capacity, 1);
}

#[test]
fn removing_middle_and_tail_tombstones_preserves_fifo_links() {
    let mut t = table(5, 0);
    let now = Instant::now();
    for _ in 0..5 {
        let id = t.register("q", now).unwrap();
        assert_eq!(t.orphan(id, now), Some("q"));
    }
    assert_eq!(t.take(2), Taken::Orphaned);
    assert_eq!(t.take(4), Taken::Orphaned);
    assert_eq!((t.oldest, t.newest), (Some(0), Some(3)));
    assert!(t.evict_oldest_tombstone());
    assert_eq!(t.take(0), Taken::Unknown);
    assert!(t.evict_oldest_tombstone());
    assert_eq!(t.take(1), Taken::Unknown);
    assert_eq!(t.take(3), Taken::Orphaned);
    assert_eq!((t.oldest, t.newest), (None, None));
    assert!(t.is_empty());
}

#[test]
fn repeated_orphan_reuse_never_leaves_stale_links() {
    let mut t = table(3, 0);
    let now = Instant::now();
    let oldest = t.register("oldest", now).unwrap();
    t.orphan(oldest, now).unwrap();
    for _ in 0..10_000 {
        let id = t.register("new", now).unwrap();
        t.orphan(id, now).unwrap();
        assert_eq!(t.take(id), Taken::Orphaned);
        assert_eq!((t.oldest, t.newest), (Some(oldest), Some(oldest)));
        assert_eq!(t.len(), 1);
    }
    assert_eq!(t.take(oldest), Taken::Orphaned);
    assert_eq!((t.oldest, t.newest), (None, None));
}

#[test]
fn closing_transfers_move_only_waiters_and_releases_table_storage() {
    struct MoveOnly(u32);

    let now = Instant::now();
    let mut t = PendingTable::with_start(32, Duration::from_secs(5), 0);
    for value in 0..32 {
        assert!(t.register(MoveOnly(value), now).is_ok());
    }
    for id in (0..32).step_by(2) {
        assert!(t.orphan(id, now).is_some());
    }
    let pending = t.drain_pending();
    assert_eq!(t.slots.capacity(), 0);
    assert!(t.is_empty());
    assert_eq!((t.oldest, t.newest), (None, None));
    let mut values: Vec<_> = pending.map(|value| value.0).collect();
    values.sort_unstable();
    assert_eq!(values, (1..32).step_by(2).collect::<Vec<_>>());
}

#[cfg(feature = "tokio-runtime")]
#[test]
fn legacy_tokio_clock_can_be_converted_at_the_boundary() {
    let now = tokio::time::Instant::now();
    let mut t = table(2, 0);
    let id = t.register("q", now).unwrap();
    assert_eq!(t.orphan(id, now), Some("q"));
    t.sweep(now + Duration::from_secs(5));
    assert!(t.is_empty());
}

#[test]
fn response_routing_handles_out_of_order_ids_and_late_answers() {
    let now = Instant::now();
    let mut t = table(4, u16::MAX - 1);
    let first = t.register("first", now).unwrap();
    let second = t.register("second", now).unwrap();
    let cancelled = t.register("cancelled", now).unwrap();
    assert_eq!(t.orphan(cancelled, now), Some("cancelled"));

    assert_eq!(t.take_response(&[]), None);
    assert_eq!(t.take_response(&[0]), None);
    assert_eq!(t.pending_len(), 2);
    assert_eq!(
        t.take_response(&second.to_be_bytes()),
        Some(Taken::Pending("second"))
    );
    assert_eq!(
        t.take_response(&cancelled.to_be_bytes()),
        Some(Taken::Orphaned)
    );
    assert_eq!(
        t.take_response(&first.to_be_bytes()),
        Some(Taken::Pending("first"))
    );
    assert_eq!(
        t.take_response(&second.to_be_bytes()),
        Some(Taken::Unknown)
    );
    assert!(t.is_empty());
}
