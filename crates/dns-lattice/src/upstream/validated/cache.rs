//! Bounded cache for directly authenticated positive answers.

use dns_lattice_model::{Message, Opcode, Rcode, RecordType};
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    rtype: RecordType,
    recursion_desired: bool,
}

struct Entry {
    answer: Message,
    inserted: Instant,
    wall_time: u64,
    ttl: u32,
}

/// This cache holds only direct positive answers with no client EDNS or
/// extra query sections. The fixed anchor zone/class belong to the backend.
pub(super) struct SecureCache {
    entries: Mutex<HashMap<Key, Entry>>,
    capacity: usize,
}

impl SecureCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    fn key(query: &Message) -> Option<Key> {
        let [question] = query.questions.as_slice() else {
            return None;
        };
        if query.header.qr
            || query.header.opcode != Opcode::Query
            || query.header.checking_disabled
            || query.header.authoritative
            || query.header.truncated
            || query.header.recursion_available
            || query.header.rcode != Rcode::NoError
            || !query.answers.is_empty()
            || !query.authorities.is_empty()
            || !query.additionals.is_empty()
        {
            return None;
        }
        Some(Key {
            rtype: question.qtype,
            recursion_desired: query.header.recursion_desired,
        })
    }

    pub(super) fn remove(&self, query: &Message) {
        if let Some(key) = Self::key(query) {
            self.entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        }
    }

    pub(super) fn get(&self, query: &Message, wall_time: u64) -> Option<Message> {
        let key = Self::key(query)?;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&key)?;
        let elapsed = entry.inserted.elapsed();
        let wall_elapsed = wall_time.checked_sub(entry.wall_time);
        if elapsed >= Duration::from_secs(u64::from(entry.ttl))
            || wall_elapsed.is_none_or(|age| age >= u64::from(entry.ttl))
        {
            entries.remove(&key);
            return None;
        }
        // Round elapsed monotonic time upward so forwarding the integer TTL
        // cannot extend the original validated lifetime.
        let monotonic_age = elapsed
            .as_secs()
            .saturating_add(u64::from(elapsed.subsec_nanos() != 0));
        let age = monotonic_age.max(wall_elapsed.unwrap());
        let remaining = u64::from(entry.ttl).saturating_sub(age) as u32;
        if remaining == 0 {
            entries.remove(&key);
            return None;
        }
        let mut answer = entry.answer.clone();
        answer.header.id = query.header.id;
        answer.header.recursion_desired = query.header.recursion_desired;
        answer.header.authoritative = false;
        answer.header.checking_disabled = false;
        answer.header.authenticated_data = query.header.authenticated_data;
        answer.questions = query.questions.clone();
        for record in &mut answer.answers {
            record.ttl = record.ttl.min(remaining);
        }
        answer
            .answers
            .retain(|record| record.rtype != RecordType::Other(46));
        Some(answer)
    }

    pub(super) fn insert(
        &self,
        query: &Message,
        answer: &Message,
        wall_time: u64,
        inserted: Instant,
        ttl: u32,
    ) {
        let Some(key) = Self::key(query) else { return };
        if self.capacity == 0 || ttl == 0 || answer.encode().is_err() {
            return;
        }
        let mut answer = answer.clone();
        answer.authorities.clear();
        answer.additionals.clear();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= self.capacity
            && !entries.contains_key(&key)
            && let Some(victim) = entries.keys().next().copied()
        {
            entries.remove(&victim);
        }
        entries.insert(
            key,
            Entry {
                answer,
                inserted,
                wall_time,
                ttl,
            },
        );
    }
}

#[cfg(test)]
mod tests;
