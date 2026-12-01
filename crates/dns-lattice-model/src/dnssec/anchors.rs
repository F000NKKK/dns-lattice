//! Immutable trust anchors for DNSSEC validation.
//!
//! A `TrustAnchorSet` is application-owned configuration. It is built in
//! memory and passed to a validator; this module performs no filesystem or
//! network I/O and implements no RFC 5011 automatic rollover or persistence.
//! Operators that need a different anchor policy build their own set from
//! DNSKEY RDATA they have obtained and verified externally.
//!
//! The default set contains the two ICANN root key-signing keys that remained
//! published when the 2024 root KSK rollover completed: key tag 20326
//! (2018 KSK, RFC 7958/7935-era material) and key tag 38696 (2024 KSK).
//! Both are RSA/SHA-256 (algorithm 8) keys with the zone-key flag and the
//! DNSSEC protocol value. Bundling both lets a validating resolver bridge the
//! rollover without trusting only one key.
//!
//! The RSA public-key bytes below are standard base64 (`+` and `/`), the same
//! encoding used in a zone file DNSKEY record. The decoded bytes are the
//! version-independent DNSKEY public-key field; they are checked at test time
//! against the reference material bundled with Hickory 0.26.3, and each
//! anchor's key tag is re-derived from the full DNSKEY RDATA rather than
//! trusted from a label.
//!
//! That test establishes byte-for-byte agreement with the comparator, not
//! independent publication. Confirming the material against ICANN's published
//! trust-anchor XML/DS record (`https://data.iana.org/root-anchors/`) cannot be
//! done from the local repository and remains an external release-gate check:
//! before relying on the bundled set, an operator or release engineer must
//! compare it to the current ICANN root trust-anchor file. This module makes no
//! network request to do so.

use crate::{
    Name, ResourceRecord,
    dnssec::{
        Dnskey, DnskeyAuthenticationError, Ds, Rrsig,
        crypto::{DsDigest, SignatureVerifier},
    },
};

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A single DNSSEC trust anchor: an owner name and its complete DNSKEY RDATA.
///
/// The stored RDATA is the immutable DNSKEY wire form. Construction validates
/// the fixed header, the protocol value, the zone-key flag, the supported
/// algorithm and the algorithm-specific key encoding so an unusable anchor is
/// rejected up front rather than during response validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    owner: Name,
    rdata: Vec<u8>,
    algorithm: u8,
    key_tag: u16,
}

impl TrustAnchor {
    /// Builds an anchor for `owner` from complete DNSKEY RDATA.
    ///
    /// Rejects RDATA that does not parse as a DNSKEY, is not protocol 3, does
    /// not carry the zone-key (ZONE) flag, or does not use an accepted
    /// trust-anchor algorithm (8, 10, 13, 14 or 15) with a key whose encoding
    /// is valid for that algorithm. This anchor-key allowlist is intentionally
    /// narrower than the signature-verification matrix: legacy algorithms 5/7
    /// are supported for verifying received DNSKEY/RRSIG data, but are not
    /// accepted for configured trust-anchor keys.
    pub fn new(owner: Name, dnskey_rdata: Vec<u8>) -> Result<Self, AnchorError> {
        let parsed = Dnskey::parse(&dnskey_rdata).ok_or(AnchorError::InvalidDnskey)?;
        if parsed.protocol() != 3 {
            return Err(AnchorError::InvalidProtocol);
        }
        // Presence of the zone-key bit (0x0100); the SEP bit is not required.
        if parsed.flags() & 0x0100 == 0 {
            return Err(AnchorError::NotZoneKey);
        }
        check_supported_key(parsed.algorithm(), parsed.public_key())?;
        let key_tag = parsed.key_tag().ok_or(AnchorError::InvalidDnskey)?;
        let algorithm = parsed.algorithm();
        Ok(Self {
            owner,
            rdata: dnskey_rdata,
            algorithm,
            key_tag,
        })
    }

    /// Builds an anchor from the unmodified public-key bytes of an
    /// algorithm-8 root KSK. Convenience constructor for the bundled
    /// material; it reassembles the DNSKEY RDATA with flags 257 and
    /// protocol 3.
    fn root_rsa_sha256(public_key: &[u8]) -> Self {
        let mut rdata = Vec::with_capacity(4 + public_key.len());
        rdata.extend_from_slice(&257u16.to_be_bytes());
        rdata.push(3);
        rdata.push(8);
        rdata.extend_from_slice(public_key);
        let parsed = Dnskey::parse(&rdata).expect("bundled anchor RDATA is well-formed");
        let key_tag = parsed.key_tag().expect("algorithm 8 has a key tag");
        Self {
            owner: Name::root(),
            rdata,
            algorithm: 8,
            key_tag,
        }
    }

    /// Anchor owner name (the root zone for bundled anchors).
    pub fn owner(&self) -> &Name {
        &self.owner
    }

    /// Complete DNSKEY RDATA exactly as it appears on the wire.
    pub fn rdata(&self) -> &[u8] {
        &self.rdata
    }

    /// Parsed DNSKEY view over the stored RDATA.
    pub fn dnskey(&self) -> Dnskey<'_> {
        Dnskey::parse(&self.rdata).expect("anchor RDATA is validated at construction")
    }

    /// DNSSEC signature algorithm of the anchor key.
    pub fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// RFC 4034 key tag derived from the RDATA.
    pub fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// DNSKEY flags word (for bundled root anchors, 257).
    pub fn flags(&self) -> u16 {
        self.dnskey().flags()
    }
}

/// Base64 (standard alphabet, `=` padding) public-key field of root KSK
/// 2018, key tag 20326, algorithm 8.
const ROOT_KSK_2018: &str = "\
AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq
7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnI
DdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb
9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTId
sIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qih
ylGa8subX2Nn6UwNR1AkUTV74bU=";

/// Base64 public-key field of root KSK 2024, key tag 38696, algorithm 8.
const ROOT_KSK_2024: &str = "\
AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyG
wCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8
e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/
dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGO
HOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2
vaF18UYH9Z9GNUUeayffKC73PYc=";

/// An immutable, validated set of trust anchors used to start a chain.
///
/// A set is never empty: construction and every mutation reject an empty
/// result. Anchors are stored in insertion order, which is also the order a
/// validator should try them in; duplicate anchors (same owner, RDATA) are
/// collapsed so a repeated add is a no-op.
///
/// The set supports multiple simultaneous anchors so an operator can bridge a
/// rollover, and an explicit replacement so an operator can drop a retired
/// key. There is no automatic rollover: this type never contacts the network,
/// reads files or persists state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchorSet {
    anchors: Vec<TrustAnchor>,
}

impl TrustAnchorSet {
    /// The bundled current root anchors (key tags 20326 and 38696).
    #[must_use]
    pub fn root() -> Self {
        let mut set = Self {
            anchors: Vec::with_capacity(2),
        };
        set.anchors
            .push(TrustAnchor::root_rsa_sha256(&decode_base64(ROOT_KSK_2018)));
        set.anchors
            .push(TrustAnchor::root_rsa_sha256(&decode_base64(ROOT_KSK_2024)));
        set
    }

    /// A set containing exactly the supplied anchors, in order.
    ///
    /// Returns [`AnchorError::EmptySet`] when `anchors` is empty or all its
    /// entries are duplicates of one another.
    pub fn new(anchors: Vec<TrustAnchor>) -> Result<Self, AnchorError> {
        let mut set = Self {
            anchors: Vec::new(),
        };
        for anchor in anchors {
            set.push_unique(anchor);
        }
        if set.anchors.is_empty() {
            return Err(AnchorError::EmptySet);
        }
        Ok(set)
    }

    /// The bundled root set after replacing every current anchor with
    /// `anchors`. Rejects an empty replacement.
    pub fn replace_root(anchors: Vec<TrustAnchor>) -> Result<Self, AnchorError> {
        Self::new(anchors)
    }

    /// Adds one anchor, ignoring an exact duplicate. The result can never be
    /// empty because a set with at least one anchor only grows.
    #[must_use]
    pub fn with_added(mut self, anchor: TrustAnchor) -> Self {
        self.push_unique(anchor);
        self
    }

    /// Replaces every anchor with `anchors`, rejecting an empty replacement.
    pub fn replace(&mut self, anchors: Vec<TrustAnchor>) -> Result<(), AnchorError> {
        *self = Self::new(anchors)?;
        Ok(())
    }

    /// The set ordered first by owner, then by algorithm and key tag. Use this
    /// for a stable operator-facing display; iteration order otherwise follows
    /// insertion.
    #[must_use]
    pub fn sorted(&self) -> Vec<&TrustAnchor> {
        let mut anchors: Vec<&TrustAnchor> = self.anchors.iter().collect();
        anchors.sort_by(|a, b| {
            name_key(a.owner())
                .cmp(&name_key(b.owner()))
                .then(a.algorithm().cmp(&b.algorithm()))
                .then(a.key_tag().cmp(&b.key_tag()))
        });
        anchors
    }

    /// Anchors that can start a chain for `owner` (exact owner match only).
    pub fn anchors_for(&self, owner: &Name) -> impl Iterator<Item = &TrustAnchor> {
        self.anchors.iter().filter(move |a| a.owner() == owner)
    }

    /// All anchors in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &TrustAnchor> {
        self.anchors.iter()
    }

    /// Number of anchors.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// A trustworthy set always has at least one anchor, so this is always
    /// `false`; it exists for iterator-style ergonomics.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// True when an identical anchor (same owner and RDATA) is present.
    pub fn contains(&self, anchor: &TrustAnchor) -> bool {
        self.anchors
            .iter()
            .any(|a| a.owner == anchor.owner && a.rdata == anchor.rdata)
    }

    /// Looks up an anchor by owner, algorithm and key tag.
    pub fn find(&self, owner: &Name, algorithm: u8, key_tag: u16) -> Option<&TrustAnchor> {
        self.anchors
            .iter()
            .find(|a| a.owner == *owner && a.algorithm == algorithm && a.key_tag == key_tag)
    }

    /// Checks a candidate DNSKEY RRset at an anchored owner against this
    /// set, using `now` as Unix time modulo 2^32.
    ///
    /// Each anchor located at `zone` is tried in turn: the DNSKEY in `rrset`
    /// must match it by key tag, algorithm and `digest` over the anchor's own
    /// RDATA, and `signature` must cover the whole RRset, be currently
    /// effective at `now`, and verify with the caller-supplied `verifier`.
    /// Success means the caller may treat the RRset as authenticated by this
    /// trust anchor. Nothing is fetched, no child zone is walked, and the
    /// response was already required to come from the selected upstream.
    ///
    /// The signature is checked against the RRset exactly as supplied, so
    /// callers that normalized received TTLs before canonicalization should
    /// restore the signed RRset form (or pass the record set used to build
    /// the signature) to keep the check meaningful.
    pub fn authenticate_dnskey_rrset(
        &self,
        digest: &(impl DsDigest + ?Sized),
        verifier: &(impl SignatureVerifier + ?Sized),
        zone: &Name,
        rrset: &[ResourceRecord],
        signature: &Rrsig<'_>,
        now: u32,
    ) -> Result<(), AnchorError> {
        if rrset.is_empty() {
            return Err(AnchorError::EmptyDnskeyRrset);
        }
        for anchor in self.anchors_for(zone) {
            let ds = Ds {
                key_tag: anchor.key_tag(),
                algorithm: anchor.algorithm(),
                digest_type: digest.digest_type(),
                digest: &digest.digest(zone, &anchor.dnskey()),
            };
            match ds.verify_dnskey_rrset(digest, verifier, zone, rrset, signature, now) {
                Ok(()) => return Ok(()),
                // A digest/tag mismatch for this anchor is expected when the
                // zone rotates keys; only an authentication attempt that
                // found a candidate key but produced an invalid proof is a
                // hard signal that the RRset is not anchored correctly.
                Err(DnskeyAuthenticationError::NoMatchingKey) => continue,
                Err(DnskeyAuthenticationError::UnsupportedDigest) => {
                    return Err(AnchorError::UnsupportedAlgorithm);
                }
                Err(error) => return Err(AnchorError::Signature(error)),
            }
        }
        Err(AnchorError::NoMatchingAnchor)
    }

    fn push_unique(&mut self, anchor: TrustAnchor) {
        if !self.contains(&anchor) {
            self.anchors.push(anchor);
        }
    }
}

impl Default for TrustAnchorSet {
    /// Same as [`Self::root`].
    fn default() -> Self {
        Self::root()
    }
}

/// Failure to build or mutate a trust-anchor set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnchorError {
    /// The DNSKEY RDATA was shorter than its fixed header.
    InvalidDnskey,
    /// The DNSKEY protocol value was not 3.
    InvalidProtocol,
    /// The DNSKEY did not have the zone-key flag.
    NotZoneKey,
    /// The DNSKEY used an algorithm or key length outside the supported set.
    UnsupportedAlgorithm,
    /// A set operation would leave the set empty.
    EmptySet,
    /// A DNSKEY RRset was empty when offered for anchor authentication.
    EmptyDnskeyRrset,
    /// A candidate key matched an anchor but its RRSIG over the DNSKEY RRset
    /// was invalid, outside its validity window, or malformed.
    Signature(DnskeyAuthenticationError),
    /// No anchor produced a valid signature over the offered DNSKEY RRset.
    NoMatchingAnchor,
}

impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC trust-anchor failure: {self:?}")
    }
}
impl std::error::Error for AnchorError {}

fn check_supported_key(algorithm: u8, public_key: &[u8]) -> Result<(), AnchorError> {
    let valid = match algorithm {
        8 | 10 => rsa_key_shape(public_key),
        13 => public_key.len() == 64,
        14 => public_key.len() == 96,
        15 => public_key.len() == 32,
        _ => return Err(AnchorError::UnsupportedAlgorithm),
    };
    if valid {
        Ok(())
    } else {
        Err(AnchorError::UnsupportedAlgorithm)
    }
}

/// Validates the RFC 3110 exponent-length header of an RSA DNSKEY: a
/// one-octet length for exponents up to 255 octets, or a three-octet form
/// (leading zero, then a big-endian length above 255) otherwise. Both the
/// exponent and modulus must be non-empty and must not start with a zero
/// octet. Host-endian is big-endian.
fn rsa_key_shape(key: &[u8]) -> bool {
    let Some(first) = key.first().copied() else {
        return false;
    };
    let (header, exponent_len) = if first == 0 {
        let (Some(&hi), Some(&lo)) = (key.get(1), key.get(2)) else {
            return false;
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if len <= 255 {
            return false;
        }
        (3usize, len)
    } else {
        (1usize, usize::from(first))
    };
    let Some(exponent_end) = header.checked_add(exponent_len) else {
        return false;
    };
    matches!(
        (key.get(header..exponent_end), key.get(exponent_end..)),
        (Some(e), Some(m)) if !e.is_empty() && !m.is_empty() && e[0] != 0 && m[0] != 0
    )
}

fn name_key(name: &Name) -> Vec<Vec<u8>> {
    let mut labels: Vec<Vec<u8>> = name
        .labels()
        .map(|l| l.iter().map(u8::to_ascii_lowercase).collect())
        .collect();
    labels.reverse();
    labels
}

/// Decodes standard-alphabet base64 with `=` padding (the bundled keys use
/// no whitespace). Kept in-crate so the model crate gains no base64
/// dependency for two embedded constants.
fn decode_base64(input: &str) -> Vec<u8> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(
        bytes.len().is_multiple_of(4),
        "bundled base64 must be a multiple of four characters"
    );
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    for quad in bytes.as_chunks::<4>().0 {
        let mut values = [0u8; 4];
        let mut pad = 0;
        for (slot, &byte) in values.iter_mut().zip(quad) {
            if byte == b'=' {
                pad += 1;
                continue;
            }
            assert_eq!(pad, 0, "padding may only trail a base64 quad");
            *slot = BASE64_ALPHABET
                .iter()
                .position(|&a| a == byte)
                .expect("bundled base64 uses the standard alphabet") as u8;
        }
        let triple = pack(values);
        output.extend_from_slice(&triple[..3 - pad]);
    }
    output
}

fn pack(chunk: [u8; 4]) -> [u8; 3] {
    let n = (u32::from(chunk[0]) << 18)
        | (u32::from(chunk[1]) << 12)
        | (u32::from(chunk[2]) << 6)
        | u32::from(chunk[3]);
    [(n >> 16) as u8, (n >> 8) as u8, n as u8]
}

#[cfg(test)]
mod tests;
