//! DNS wire-ID reservation and bounded cancelled-query tombstones.
//!
//! The table owns no timers or tasks. Callers supply timestamps; the legacy
//! Tokio transport can convert its clock instants at the API boundary.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, Instant};

/// Largest number of slots a [`PendingTable`] can address (the wire id is
/// 16 bits wide, and one id is always left free so allocation terminates).
const MAX_TABLE_CAPACITY: usize = u16::MAX as usize;

/// A slot of a [`PendingTable`].
enum Slot<T> {
    /// A query waiting for its answer.
    Pending(T),
    /// A cancelled query whose ID is still reserved.
    Orphan(Tombstone),
}

/// Links refer to IDs of live orphan slots in the same table. No extra
/// allocation, generation counter or stale expiry entries are necessary.
struct Tombstone {
    prev: Option<u16>,
    next: Option<u16>,
    until: Instant,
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
    /// Intrusive FIFO of live tombstones in creation order.
    oldest: Option<u16>,
    newest: Option<u16>,
    next_id: u16,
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
            oldest: None,
            newest: None,
            next_id: start,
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
    pub(crate) fn sweep(&mut self, now: impl Into<Instant>) {
        let now = now.into();
        while let Some(id) = self.oldest {
            let Some(Slot::Orphan(node)) = self.slots.get(&id) else {
                unreachable!("oldest must refer to a live tombstone");
            };
            if node.until > now {
                break;
            }
            self.evict_oldest_tombstone();
        }
    }

    /// Updates adjacent live links after a tombstone is removed.
    fn unlink(&mut self, node: Tombstone) {
        if let Some(prev) = node.prev {
            let Some(Slot::Orphan(previous)) = self.slots.get_mut(&prev) else {
                unreachable!("previous tombstone must exist");
            };
            previous.next = node.next;
        } else {
            self.oldest = node.next;
        }
        if let Some(next) = node.next {
            let Some(Slot::Orphan(following)) = self.slots.get_mut(&next) else {
                unreachable!("next tombstone must exist");
            };
            following.prev = node.prev;
        } else {
            self.newest = node.prev;
        }
    }

    /// Evicts the oldest live tombstone; `false` when there is none.
    fn evict_oldest_tombstone(&mut self) -> bool {
        let Some(id) = self.oldest else {
            return false;
        };
        let Some(Slot::Orphan(node)) = self.slots.remove(&id) else {
            unreachable!("oldest must refer to a live tombstone");
        };
        self.unlink(node);
        true
    }

    /// Reserves a fresh wire id for `value`. Gives `value` back when the
    /// table is full of pending queries.
    ///
    /// The id differs from every pending and orphaned id.
    pub(crate) fn register(&mut self, value: T, now: impl Into<Instant>) -> Result<u16, T> {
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
    pub(crate) fn orphan(&mut self, id: u16, now: impl Into<Instant>) -> Option<T> {
        self.orphan_if(id, now, |_| true)
    }

    /// Like [`PendingTable::orphan`], but only when the pending value passes
    /// `owned`: a guard that outlived its slot (the answer was delivered and
    /// the id was handed out again) must not tombstone someone else's query.
    pub(crate) fn orphan_if(
        &mut self,
        id: u16,
        now: impl Into<Instant>,
        owned: impl FnOnce(&T) -> bool,
    ) -> Option<T> {
        let slot = self.slots.get_mut(&id)?;
        match slot {
            Slot::Pending(value) if owned(value) => {}
            _ => return None,
        }
        let now = now.into();
        let node = Tombstone {
            prev: self.newest,
            next: None,
            until: now.checked_add(self.tombstone_ttl).unwrap_or(now),
        };
        let Slot::Pending(value) = std::mem::replace(slot, Slot::Orphan(node)) else {
            unreachable!("pending slot was checked");
        };
        if let Some(tail) = self.newest {
            let Some(Slot::Orphan(previous)) = self.slots.get_mut(&tail) else {
                unreachable!("newest must refer to a live tombstone");
            };
            previous.next = Some(id);
        } else {
            self.oldest = Some(id);
        }
        self.newest = Some(id);
        Some(value)
    }

    /// Routes a response by its wire ID. A short frame cannot identify any
    /// query and leaves every slot intact. Decoding and question validation
    /// remain the transport's responsibility.
    pub(crate) fn take_response(&mut self, frame: &[u8]) -> Option<Taken<T>> {
        let id = u16::from_be_bytes(*frame.first_chunk::<2>()?);
        Some(self.take(id))
    }

    /// Removes the slot for an answer that arrived with `id`.
    pub(crate) fn take(&mut self, id: u16) -> Taken<T> {
        match self.slots.remove(&id) {
            Some(Slot::Pending(value)) => Taken::Pending(value),
            Some(Slot::Orphan(node)) => {
                self.unlink(node);
                Taken::Orphaned
            }
            None => Taken::Unknown,
        }
    }

    /// Removes every slot, returning the pending values (the connection is
    /// closing and all its waiters must be failed).
    pub(crate) fn drain_pending(&mut self) -> impl Iterator<Item = T> + use<T> {
        self.oldest = None;
        self.newest = None;
        // Transfer the entire map out of the locked connection. Iteration
        // and destruction happen outside that lock, with no second buffer.
        std::mem::take(&mut self.slots)
            .into_values()
            .filter_map(|slot| match slot {
                Slot::Pending(value) => Some(value),
                Slot::Orphan(_) => None,
            })
    }
}

#[cfg(test)]
#[path = "table/tests.rs"]
mod tests;
