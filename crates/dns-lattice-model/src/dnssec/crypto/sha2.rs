//! SHA-2 DS digest implementations (RFC 4509 and RFC 6605).

use super::DsDigest;
use crate::{Name, dnssec::Dnskey};
use sha2::{Digest, Sha256, Sha384};

fn compute<D: Digest>(owner: &Name, key: &Dnskey<'_>) -> Vec<u8> {
    let mut hasher = D::new();
    for label in owner.labels() {
        hasher.update([label.len() as u8]);
        for byte in label {
            hasher.update([byte.to_ascii_lowercase()]);
        }
    }
    hasher.update([0]);
    hasher.update(key.wire());
    hasher.finalize().to_vec()
}

/// SHA-256 DS digest (type 2).
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256Digest;

impl DsDigest for Sha256Digest {
    fn digest_type(&self) -> u8 {
        2
    }
    fn digest(&self, owner: &Name, key: &Dnskey<'_>) -> Vec<u8> {
        compute::<Sha256>(owner, key)
    }
}

/// SHA-384 DS digest (type 4).
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha384Digest;

impl DsDigest for Sha384Digest {
    fn digest_type(&self) -> u8 {
        4
    }
    fn digest(&self, owner: &Name, key: &Dnskey<'_>) -> Vec<u8> {
        compute::<Sha384>(owner, key)
    }
}

#[cfg(test)]
mod tests;
