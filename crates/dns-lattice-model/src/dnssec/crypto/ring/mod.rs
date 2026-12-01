//! DNSSEC signature verification using ring.

mod ecdsa;
mod ed25519;
mod rsa;

use super::{CryptoError, SignatureVerifier};

/// ring backend: RSA/SHA-1 (5, 7 — verification-only legacy), RSA/SHA-256
/// (8), RSA/SHA-512 (10), ECDSA P-256 (13), P-384 (14), and Ed25519 (15).
/// RSA moduli must be 1024–8192 bits. Algorithms 1 (RSAMD5), 3 (DSA),
/// 6 (DSA-NSEC3-SHA1), 12 (GOST) and 16 (Ed448) are unsupported.
#[derive(Debug, Default, Clone, Copy)]
pub struct RingVerifier;

impl SignatureVerifier for RingVerifier {
    fn verify(
        &self,
        algorithm: u8,
        public_key: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        match algorithm {
            5 | 7 | 8 | 10 => rsa::verify(algorithm, public_key, data, signature),
            13 | 14 => ecdsa::verify(algorithm, public_key, data, signature),
            15 => ed25519::verify(public_key, data, signature),
            _ => Err(CryptoError::UnsupportedAlgorithm),
        }
    }
}

#[cfg(test)]
mod tests;
