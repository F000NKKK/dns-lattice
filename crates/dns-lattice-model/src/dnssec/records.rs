//! DNSKEY and DS RDATA views and DNSKEY-RRset authentication.
//!
//! These are the fundamental DNSSEC record helpers. They parse wire RDATA,
//! compute key tags and DS digests, and check a DNSKEY RRset against a
//! caller-authenticated DS; they do not establish trust on their own.

use super::crypto::{DsDigest, SignatureVerifier};
use super::rrsig::{Rrsig, SignatureError};

use crate::{Name, RData, ResourceRecord};

/// A DNSKEY RDATA view (RFC 4034 section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dnskey<'a> {
    flags: u16,
    protocol: u8,
    algorithm: u8,
    public_key: &'a [u8],
    wire: &'a [u8],
}

impl<'a> Dnskey<'a> {
    /// DNSKEY flags.
    pub fn flags(&self) -> u16 {
        self.flags
    }

    /// Protocol field; DNSSEC validation requires the value 3.
    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    /// DNSSEC public-key algorithm number.
    pub fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Algorithm-specific public-key bytes.
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// Parses DNSKEY RDATA, returning `None` when its fixed header is truncated.
    /// Also rejects data exceeding the DNS RDLENGTH limit. This does not
    /// check the protocol value or validate the key.
    pub fn parse(rdata: &'a [u8]) -> Option<Self> {
        if rdata.len() > usize::from(u16::MAX) {
            return None;
        }
        let [a, b, protocol, algorithm, key @ ..] = rdata else {
            return None;
        };
        Some(Self {
            flags: u16::from_be_bytes([*a, *b]),
            protocol: *protocol,
            algorithm: *algorithm,
            public_key: key,
            wire: rdata,
        })
    }

    /// The complete DNSKEY RDATA this view was parsed from.
    ///
    /// Crate-internal: DS digest implementations hash exactly these bytes.
    pub(crate) fn wire(&self) -> &'a [u8] {
        self.wire
    }

    /// Calculates the RFC 4034 Appendix B key tag.
    ///
    /// Returns `None` if an algorithm 1 key is too short for its legacy tag.
    /// A matching key tag does not authenticate a key or establish trust.
    pub fn key_tag(&self) -> Option<u16> {
        if self.algorithm == 1 {
            let len = self.public_key.len();
            return (len >= 3)
                .then(|| u16::from_be_bytes([self.public_key[len - 3], self.public_key[len - 2]]));
        }
        let mut sum = 0u32;
        for (index, byte) in self.wire.iter().enumerate() {
            sum += if index & 1 == 0 {
                u32::from(*byte) << 8
            } else {
                u32::from(*byte)
            };
        }
        sum += (sum >> 16) & 0xffff;
        Some(sum as u16)
    }
}

/// A delegation signer (DS) RDATA view (RFC 4034 section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ds<'a> {
    /// Tag of the referenced DNSKEY.
    pub key_tag: u16,
    /// DNSKEY public-key algorithm number.
    pub algorithm: u8,
    /// DS digest algorithm number.
    pub digest_type: u8,
    /// Digest bytes, without validation of algorithm or length.
    pub digest: &'a [u8],
}

impl<'a> Ds<'a> {
    /// Parses DS RDATA, returning `None` when its fixed header is truncated.
    /// Also rejects data exceeding the DNS RDLENGTH limit. The digest and trust
    /// chain are not verified.
    pub fn parse(rdata: &'a [u8]) -> Option<Self> {
        if rdata.len() > usize::from(u16::MAX) {
            return None;
        }
        let [a, b, algorithm, digest_type, digest @ ..] = rdata else {
            return None;
        };
        Some(Self {
            key_tag: u16::from_be_bytes([*a, *b]),
            algorithm: *algorithm,
            digest_type: *digest_type,
            digest,
        })
    }

    /// Tests whether this DS has the key tag, algorithm and digest
    /// of `key` under `owner`. A match alone does not authenticate the DS,
    /// validate key flags/protocol, or validate any DNSSEC signatures.
    /// A digest type mismatch or malformed digest length returns `false`.
    pub fn matches_dnskey(
        &self,
        digest: &(impl DsDigest + ?Sized),
        owner: &Name,
        key: &Dnskey<'_>,
    ) -> bool {
        self.digest_type == digest.digest_type()
            && key.key_tag() == Some(self.key_tag)
            && key.algorithm() == self.algorithm
            && self.digest == digest.digest(owner, key)
    }

    /// Checks a DNSKEY RRset against this already-authenticated DS record.
    ///
    /// The DS owner must have been authenticated as `zone` by the caller.
    /// This checks the digest against every DNSKEY candidate and requires a
    /// valid, currently effective RRSIG made by a matching key. One DS and
    /// one RRSIG are checked per call; digest preference, multiple trust
    /// anchors, parent-zone validation and response validation remain the
    /// caller's responsibility. A result is meaningful only if `digest` and
    /// `verifier` are trusted implementations.
    pub fn verify_dnskey_rrset(
        &self,
        digest: &(impl DsDigest + ?Sized),
        verifier: &(impl SignatureVerifier + ?Sized),
        zone: &Name,
        rrset: &[ResourceRecord],
        signature: &Rrsig<'_>,
        now: u32,
    ) -> Result<(), DnskeyAuthenticationError> {
        if self.digest_type != digest.digest_type() {
            return Err(DnskeyAuthenticationError::UnsupportedDigest);
        }
        if signature.type_covered != 48 || rrset.is_empty() {
            return Err(DnskeyAuthenticationError::InvalidRrset);
        }
        let class = rrset[0].class;
        let mut last_error = None;
        for rr in rrset {
            let RData::Unknown { rtype: 48, data } = &rr.rdata else {
                continue;
            };
            let Some(key) = Dnskey::parse(data) else {
                continue;
            };
            if !self.matches_dnskey(digest, zone, &key) {
                continue;
            }
            match signature.verify_at(verifier, zone, &key, zone, class, rrset, now) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.map_or(
            DnskeyAuthenticationError::NoMatchingKey,
            DnskeyAuthenticationError::Signature,
        ))
    }
}

/// Failure to check a DNSKEY RRset against a supplied authenticated DS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnskeyAuthenticationError {
    /// The selected digest implementation does not match the DS digest type.
    UnsupportedDigest,
    /// The RRset is empty or the signature covers a type other than DNSKEY.
    InvalidRrset,
    /// No DNSKEY in the RRset matches the supplied DS.
    NoMatchingKey,
    /// The matching key did not produce a valid signature on this RRset.
    Signature(SignatureError),
}

impl std::fmt::Display for DnskeyAuthenticationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSKEY RRset authentication failed: {self:?}")
    }
}
impl std::error::Error for DnskeyAuthenticationError {}
