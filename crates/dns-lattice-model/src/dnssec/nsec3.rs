//! NSEC3 wire-record parsing (RFC 5155).
//!
//! Parsing does not authenticate records or prove that a
//! name or type is absent. Algorithm, flags and iteration limits are policy
//! decisions for a validator.

/// A borrowed view of NSEC3 RDATA. Unknown algorithms and flag bits are
/// preserved; the caller must decide whether they are supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nsec3<'a> {
    algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
    next_hash: &'a [u8],
    bitmap: &'a [u8],
}

impl<'a> Nsec3<'a> {
    /// Parses a complete RDATA field, including an optionally empty type
    /// bitmap (used for empty nonterminals). Rejects an empty next hash,
    /// truncated fields, malformed bitmap windows and oversized RDATA.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() > usize::from(u16::MAX) || data.len() < 6 {
            return None;
        }
        let salt_end = 5usize.checked_add(usize::from(data[4]))?;
        let salt = data.get(5..salt_end)?;
        let hash_len = usize::from(*data.get(salt_end)?);
        if hash_len == 0 {
            return None;
        }
        let hash_start = salt_end + 1;
        let hash_end = hash_start.checked_add(hash_len)?;
        let next_hash = data.get(hash_start..hash_end)?;
        let bitmap = data.get(hash_end..)?;
        if !super::type_bitmap::valid(bitmap, true) {
            return None;
        }
        Some(Self {
            algorithm: data[0],
            flags: data[1],
            iterations: u16::from_be_bytes([data[2], data[3]]),
            salt,
            next_hash,
            bitmap,
        })
    }

    /// NSEC3 hash algorithm number.
    pub fn algorithm(&self) -> u8 {
        self.algorithm
    }
    /// Raw flags, including any bits not understood by this library.
    pub fn flags(&self) -> u8 {
        self.flags
    }
    /// Whether the opt-out bit is set; this is not proof of an unsigned delegation.
    pub fn opt_out(&self) -> bool {
        self.flags & 1 != 0
    }
    /// Additional hash iterations specified in the record.
    pub fn iterations(&self) -> u16 {
        self.iterations
    }
    /// Hash salt as encoded in RDATA.
    pub fn salt(&self) -> &'a [u8] {
        self.salt
    }
    /// Next hashed owner in binary form.
    pub fn next_hash(&self) -> &'a [u8] {
        self.next_hash
    }
    /// Whether the bitmap contains the numeric RR type.
    pub fn contains_type(&self, rtype: u16) -> bool {
        super::type_bitmap::contains(self.bitmap, rtype)
    }
}

#[cfg(test)]
mod tests;

/// Pluggable name hashing for NSEC3.
pub mod hash;
/// Restricted authenticated NSEC3 NXDOMAIN proofs.
pub mod nxdomain;
/// Restricted NSEC3 opt-out evidence for unsigned delegations.
pub mod optout;
mod owner;
/// Restricted authenticated NSEC3 denial proofs.
pub mod proof;
