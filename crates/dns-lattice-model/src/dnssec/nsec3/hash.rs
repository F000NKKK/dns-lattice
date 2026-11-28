//! Runtime-independent NSEC3 hashing with an explicit work limit.

#[cfg(feature = "dnssec-ring")]
mod ring;
#[cfg(feature = "dnssec-ring")]
pub use ring::RingSha1;

use crate::Name;

/// One NSEC3 hash algorithm. Implementations are trusted cryptographic code.
pub trait Nsec3Hasher: Send + Sync {
    /// NSEC3 algorithm number.
    fn algorithm(&self) -> u8;
    /// Hashes the concatenation of input and salt in one invocation.
    fn digest(&self, input: &[u8], salt: &[u8]) -> Vec<u8>;
}

/// Why NSEC3 name hashing was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nsec3HashError {
    /// The selected implementation does not match the record's algorithm.
    UnsupportedAlgorithm,
    /// The record requests more additional iterations than the caller allows.
    IterationLimit,
    /// The backend produced an empty, oversized or inconsistent hash length.
    InvalidDigestLength,
}

impl std::fmt::Display for Nsec3HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NSEC3 name hashing failed: {self:?}")
    }
}
impl std::error::Error for Nsec3HashError {}

impl super::Nsec3<'_> {
    /// Hashes a canonical DNS name using the record parameters (RFC 5155).
    ///
    /// The caller selects a trusted algorithm implementation and a maximum
    /// iteration count; records over that limit are rejected before hashing.
    /// A hash match alone does not authenticate a record or prove absence.
    pub fn hash_name(
        &self,
        name: &Name,
        hasher: &(impl Nsec3Hasher + ?Sized),
        max_iterations: u16,
    ) -> Result<Vec<u8>, Nsec3HashError> {
        if self.algorithm() != hasher.algorithm() {
            return Err(Nsec3HashError::UnsupportedAlgorithm);
        }
        if self.iterations() > max_iterations {
            return Err(Nsec3HashError::IterationLimit);
        }
        let mut canonical = Vec::new();
        crate::dnssec::canonical_name(name, &mut canonical);
        let mut digest = hasher.digest(&canonical, self.salt());
        let length = digest.len();
        if length == 0 || length > usize::from(u8::MAX) {
            return Err(Nsec3HashError::InvalidDigestLength);
        }
        for _ in 0..self.iterations() {
            digest = hasher.digest(&digest, self.salt());
            if digest.len() != length {
                return Err(Nsec3HashError::InvalidDigestLength);
            }
        }
        Ok(digest)
    }
}

#[cfg(test)]
mod tests;
