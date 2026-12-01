//! SHA-1 DS digest (type 1), verification-only.
//!
//! RFC 4034 §5.1.4 defines digest type 1 as SHA-1 over the canonical owner
//! name and DNSKEY RDATA. RFC 9904 keeps it MUST-implement for validation
//! because deployed zones still publish SHA-1 DS records, while forbidding
//! its use to generate new DS. This module therefore only computes and
//! compares digests; it provides no signing or DS-generation path.
//!
//! SHA-1 is supplied by ring's `SHA1_FOR_LEGACY_USE_ONLY` primitive, so the
//! digest is available whenever the `dnssec-ring` feature is enabled and no
//! extra dependency is introduced.

use super::DsDigest;
use crate::{Name, dnssec::Dnskey};

/// SHA-1 DS digest (type 1). Legacy and verification-only: it exists to
/// compare a received DS digest during validation, and this crate exposes no
/// path that generates DS records.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha1Digest;

impl DsDigest for Sha1Digest {
    fn digest_type(&self) -> u8 {
        1
    }
    fn digest(&self, owner: &Name, key: &Dnskey<'_>) -> Vec<u8> {
        // RFC 4034 §5.1.4: SHA-1 over the canonical (lowercased, length-
        // prefixed) owner name followed by the DNSKEY RDATA.
        let mut data = Vec::new();
        for label in owner.labels() {
            data.push(label.len() as u8);
            data.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        data.push(0);
        data.extend_from_slice(key.wire());
        ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data)
            .as_ref()
            .to_vec()
    }
}

#[cfg(test)]
mod tests;
