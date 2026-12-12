//! DNS wire-ID reservation and bounded cancelled-query tombstones.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use tokio::time::Instant;

use super::after;

/// Largest number of slots a [`PendingTable`] can address (the wire id is
/// 16 bits wide, and one id is always left free so allocation terminates).
const MAX_TABLE_CAPACITY: usize = u16::MAX as usize;

/// A slot of a [`PendingTable`].
enum Slot<T> {
    /// A query waiting for its answer.
    Pending(T),
    /// A cancelled query whose id is still reserved; the number identifies
    /// the tombstone in the expiry queue.
    Orphan(u64),
}

/// What [`PendingTable::take`] found for an id.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Taken<T> {
    /// The id belonged to a pending query.
    Pending(T),
    /// The id belonged to a cancelled query (its tombstone is consumed): a
    /// late answer that must be dropped, never delivered.
    Orphaned,
    /// The id is not reserved: an unsolicited frame.
    Unknown,
}

/// The per-connection table of queries awaiting an answer, keyed by the wire
/// message id.
///
/// Ids are allocated from a random start, incrementing and skipping every id
/// that is pending or orphaned, so an id is not reused until the counter has
/// wrapped past it. A query that is cancelled or times out becomes an
/// *orphan* (a tombstone) that keeps its id reserved for `tombstone_ttl`, so
/// a late answer to it can be recognised and dropped rather than delivered
/// to a newer query. The table holds at most `capacity` slots, pending and
/// orphaned together; when it is full of tombstones the oldest is evicted
/// for a new query, and when it is full of pending queries registration is
/// refused.
pub(crate) struct PendingTable<T> {
    slots: HashMap<u16, Slot<T>>,
    /// Tombstones in creation order: (id, tombstone number, expiry).
    tombstones: VecDeque<(u16, u64, Instant)>,
    next_id: u16,
    next_tombstone: u64,
    capacity: usize,
    tombstone_ttl: Duration,
}

impl<T> PendingTable<T> {
    /// Creates a table of at most `capacity` slots (at least 1, at most
    /// 65 535) whose tombstones live `tombstone_ttl`, starting the id
    /// counter at a random value.
    pub(crate) fn new(capacity: usize, tombstone_ttl: Duration) -> Self {
        // `RandomState` is keyed from the operating system's entropy, which
        // makes the start unpredictable without a new dependency.
        let start = RandomState::new().hash_one(0_u8) as u16;
        Self::with_start(capacity, tombstone_ttl, start)
    }

    /// Like [`PendingTable::new`] with an explicit first id.
    pub(crate) fn with_start(capacity: usize, tombstone_ttl: Duration, start: u16) -> Self {
        PendingTable {
            slots: HashMap::new(),
            tombstones: VecDeque::new(),
            next_id: start,
            next_tombstone: 0,
            capacity: capacity.clamp(1, MAX_TABLE_CAPACITY),
            tombstone_ttl,
        }
    }

    /// Slots in use, pending and orphaned.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether no slot is in use.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Slots holding a pending query.
    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.slots
            .values()
            .filter(|s| matches!(s, Slot::Pending(_)))
            .count()
    }

    /// Drops the tombstones that expired at or before `now`.
    pub(crate) fn sweep(&mut self, now: Instant) {
        while let Some(&(id, number, until)) = self.tombstones.front() {
            if until > now {
                break;
            }
            self.tombstones.pop_front();
            if matches!(self.slots.get(&id), Some(Slot::Orphan(n)) if *n == number) {
                self.slots.remove(&id);
            }
        }
    }

    /// Evicts the oldest live tombstone; `false` when there is none.
    fn evict_oldest_tombstone(&mut self) -> bool {
        while let Some((id, number, _)) = self.tombstones.pop_front() {
            if matches!(self.slots.get(&id), Some(Slot::Orphan(n)) if *n == number) {
                self.slots.remove(&id);
                return true;
            }
        }
        false
    }

    /// Reserves a fresh wire id for `value`. Gives `value` back when the
    /// table is full of pending queries.
    ///
    /// The id differs from every pending and orphaned id.
    pub(crate) fn register(&mut self, value: T, now: Instant) -> std::result::Result<u16, T> {
        self.sweep(now);
        if self.slots.len() >= self.capacity && !self.evict_oldest_tombstone() {
            return Err(value);
        }
        // `len < capacity <= 65_535` leaves at least one id free, so the scan
        // terminates.
        loop {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if let std::collections::hash_map::Entry::Vacant(slot) = self.slots.entry(id) {
                slot.insert(Slot::Pending(value));
                return Ok(id);
            }
        }
    }

    /// Turns a pending query into a tombstone (it was cancelled or timed
    /// out), returning its value. `None` when `id` is not pending.
    #[cfg(test)]
    pub(crate) fn orphan(&mut self, id: u16, now: Instant) -> Option<T> {
        self.orphan_if(id, now, |_| true)
    }

    /// Like [`PendingTable::orphan`], but only when the pending value passes
    /// `owned`: a guard that outlived its slot (the answer was delivered and
    /// the id was handed out again) must not tombstone someone else's query.
    pub(crate) fn orphan_if(
        &mut self,
        id: u16,
        now: Instant,
        owned: impl FnOnce(&T) -> bool,
    ) -> Option<T> {
        match self.slots.get(&id) {
            Some(Slot::Pending(value)) if owned(value) => {}
            _ => return None,
        }
        let number = self.next_tombstone;
        self.next_tombstone += 1;
        let until = after(now, self.tombstone_ttl).unwrap_or(now);
        match self.slots.insert(id, Slot::Orphan(number)) {
            Some(Slot::Pending(value)) => {
                self.tombstones.push_back((id, number, until));
                Some(value)
            }
            _ => None,
        }
    }

    /// Removes the slot for an answer that arrived with `id`.
    pub(crate) fn take(&mut self, id: u16) -> Taken<T> {
        match self.slots.remove(&id) {
            Some(Slot::Pending(value)) => Taken::Pending(value),
            Some(Slot::Orphan(number)) => {
                // Drop the now-meaningless expiry entry so the queue stays
                // bounded by the slots in use.
                if let Some(pos) = self
                    .tombstones
                    .iter()
                    .position(|&(i, n, _)| i == id && n == number)
                {
                    self.tombstones.remove(pos);
                }
                Taken::Orphaned
            }
            None => Taken::Unknown,
        }
    }

    /// Removes every slot, returning the pending values (the connection is
    /// closing and all its waiters must be failed).
    pub(crate) fn drain_pending(&mut self) -> Vec<T> {
        self.tombstones.clear();
        self.slots
            .drain()
            .filter_map(|(_, slot)| match slot {
                Slot::Pending(value) => Some(value),
                Slot::Orphan(_) => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
