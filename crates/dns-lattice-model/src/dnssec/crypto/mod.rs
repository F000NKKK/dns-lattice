//! Pluggable, runtime-independent DNSSEC signature verification backends.

#[cfg(feature = "dnssec-ring")]
mod ring;
// SHA-1 DS digest uses ring's SHA-1 primitive, so it is gated on ring, not
// on the separate SHA-2 digest feature.
#[cfg(feature = "dnssec-ring")]
mod sha1;
#[cfg(feature = "dnssec-sha2")]
mod sha2;
#[cfg(feature = "dnssec-ring")]
pub use ring::RingVerifier;
#[cfg(feature = "dnssec-ring")]
pub use sha1::Sha1Digest;
#[cfg(feature = "dnssec-sha2")]
pub use sha2::{Sha256Digest, Sha384Digest};

use crate::{Name, dnssec::Dnskey};

/// Computes one DS digest algorithm over a canonical DNSKEY owner and RDATA.
/// A digest match is not a validation of trust, key flags or signatures.
pub trait DsDigest: Send + Sync {
    /// DNSSEC DS digest type number.
    fn digest_type(&self) -> u8;
    /// Computes the complete digest for `key` and its owner.
    fn digest(&self, owner: &Name, key: &Dnskey<'_>) -> Vec<u8>;
}

/// A cryptographic backend for DNSSEC signature algorithms.
///
/// Inputs are the DNSKEY public-key field, canonical signed data, and the
/// RRSIG signature field. Implementations must reject malformed keys and
/// signatures. This trait does not establish DNSSEC trust or validate time.
pub trait SignatureVerifier: Send + Sync {
    /// Checks a signature using a DNSSEC algorithm number.
    fn verify(
        &self,
        algorithm: u8,
        public_key: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;
}

/// Result of a cryptographic signature operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// This backend does not support the requested algorithm.
    UnsupportedAlgorithm,
    /// The key or signature is malformed, or signature verification failed.
    InvalidSignature,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC cryptographic verification failed: {self:?}")
    }
}
impl std::error::Error for CryptoError {}
