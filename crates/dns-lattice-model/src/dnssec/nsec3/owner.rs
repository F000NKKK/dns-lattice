//! NSEC3 owner decoding and hash-interval comparisons.

use super::Nsec3;
use crate::Name;

impl Nsec3<'_> {
    /// Decodes an NSEC3 owner immediately below `zone` from base32hex.
    /// Rejects invalid symbols, noncanonical trailing bits and hash lengths
    /// inconsistent with the record. This does not authenticate the owner.
    pub fn owner_hash(&self, owner: &Name, zone: &Name) -> Option<Vec<u8>> {
        if owner.label_count() != zone.label_count() + 1 || !owner.ends_with(zone) {
            return None;
        }
        let label = owner.labels().next()?;
        let mut output = Vec::with_capacity(label.len() * 5 / 8);
        let mut bits = 0u16;
        let mut available = 0u8;
        for &byte in label {
            let value = match byte.to_ascii_uppercase() {
                b'0'..=b'9' => byte.to_ascii_uppercase() - b'0',
                b'A'..=b'V' => byte.to_ascii_uppercase() - b'A' + 10,
                _ => return None,
            };
            bits = (bits << 5) | u16::from(value);
            available += 5;
            if available >= 8 {
                available -= 8;
                output.push((bits >> available) as u8);
                bits &= (1 << available) - 1;
            }
        }
        if available >= 5 || bits != 0 || output.len() != self.next_hash().len() {
            return None;
        }
        Some(output)
    }

    /// Tests the open hash interval from `owner` to `next_hash`, including
    /// wraparound. Returns `None` for mismatched or empty hash lengths.
    /// A match is not authenticated proof of nonexistence.
    pub fn covers_hash(&self, owner: &[u8], target: &[u8]) -> Option<bool> {
        let next = self.next_hash();
        if owner.is_empty() || owner.len() != next.len() || target.len() != next.len() {
            return None;
        }
        Some(match owner.cmp(next) {
            std::cmp::Ordering::Less => owner < target && target < next,
            std::cmp::Ordering::Greater => owner < target || target < next,
            std::cmp::Ordering::Equal => owner != target,
        })
    }
}

#[cfg(test)]
mod tests;
