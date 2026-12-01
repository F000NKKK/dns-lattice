//! RRSIG RDATA view, signed-data canonicalization entry point, and helpers.
//!
//! Parses RRSIG records, reconstructs the bytes a signature covers, and
//! performs identity/time/signature checks with a caller-supplied backend.
//! None of these functions authenticate a DNSKEY, build a chain of trust, or
//! validate a DNS response.

use super::canonical::{canonical_name, canonical_rdata};
use super::crypto::{CryptoError, SignatureVerifier};
use super::{CanonicalError, Dnskey};

use crate::{Class, Name, ResourceRecord};

/// A parsed RRSIG RDATA view (RFC 4034 section 3.1).
///
/// Parsing does not verify the signature, timestamps, signer authority, or
/// the covered RRset. The signer name is owned; the signature borrows RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig<'a> {
    /// Numeric type of the covered RRset.
    pub type_covered: u16,
    /// DNSSEC signature algorithm number.
    pub algorithm: u8,
    /// Number of labels in the original owner name.
    pub labels: u8,
    /// Original TTL of the signed RRset.
    pub original_ttl: u32,
    /// Signature expiration in DNS serial-number time.
    pub expiration: u32,
    /// Signature inception in DNS serial-number time.
    pub inception: u32,
    /// Tag of the signing DNSKEY.
    pub key_tag: u16,
    /// Signer name, which must be uncompressed on the wire.
    pub signer: Name,
    /// Algorithm-specific signature bytes.
    pub signature: &'a [u8],
}

impl<'a> Rrsig<'a> {
    /// Checks the RRSIG time window against Unix seconds modulo 2³², using
    /// DNS serial-number arithmetic. Inception and expiration are inclusive.
    /// Windows of 2³¹ seconds or longer are ambiguous and return `false`.
    /// The caller supplies time; no clock or runtime is required.
    pub fn valid_at(&self, now: u32) -> bool {
        let duration = self.expiration.wrapping_sub(self.inception);
        duration < (1 << 31) && now.wrapping_sub(self.inception) <= duration
    }

    /// Computes the maximum cache TTL in seconds for an authenticated RRset
    /// and this particular RRSIG, as specified by RFC 4035 section 5.3.3.
    ///
    /// `rrset_ttls` contains the received TTL of every record in the RRset;
    /// `rrsig_ttl` is the received TTL of the RRSIG used to authenticate it.
    /// Returns `None` for an empty RRset or an invalid signature time window.
    /// The caller must first authenticate the RRset and signature, and must
    /// separately apply any shorter limits imposed by the proof or cache policy.
    /// This calculation does not verify a signature or authenticate a chain.
    pub fn authenticated_ttl(&self, now: u32, rrsig_ttl: u32, rrset_ttls: &[u32]) -> Option<u32> {
        if !self.valid_at(now) {
            return None;
        }
        let rrset_ttl = *rrset_ttls.iter().min()?;
        Some(
            rrset_ttl
                .min(rrsig_ttl)
                .min(self.original_ttl)
                .min(self.expiration.wrapping_sub(now)),
        )
    }

    /// Parses RRSIG RDATA. Returns `None` for an oversized or truncated
    /// record, a malformed name, or a compressed signer name.
    pub fn parse(rdata: &'a [u8]) -> Option<Self> {
        if rdata.len() > usize::from(u16::MAX) || rdata.len() < 19 {
            return None;
        }
        let mut cursor = 18;
        // RFC 4034 forbids compression in the signer name. Validate the
        // encoding before using the general DNS name decoder, which permits
        // pointers for ordinary names.
        loop {
            let length = usize::from(*rdata.get(cursor)?);
            if length > 63 {
                return None;
            }
            cursor += 1;
            if length == 0 {
                break;
            }
            cursor = cursor.checked_add(length)?;
            if cursor > rdata.len() {
                return None;
            }
        }
        let mut name_pos = 18;
        let signer = crate::message::decode_name(rdata, &mut name_pos).ok()?;
        debug_assert_eq!(name_pos, cursor);
        Some(Self {
            type_covered: u16::from_be_bytes([rdata[0], rdata[1]]),
            algorithm: rdata[2],
            labels: rdata[3],
            original_ttl: u32::from_be_bytes(rdata[4..8].try_into().ok()?),
            expiration: u32::from_be_bytes(rdata[8..12].try_into().ok()?),
            inception: u32::from_be_bytes(rdata[12..16].try_into().ok()?),
            key_tag: u16::from_be_bytes([rdata[16], rdata[17]]),
            signer,
            signature: &rdata[cursor..],
        })
    }

    /// Builds the canonical bytes covered by this RRSIG for an RRset.
    ///
    /// `owner` and `class` are the RRSIG record's owner and class. Every
    /// record must match them and the covered type. The method reconstructs
    /// wildcard owners, uses the original TTL, sorts canonical RDATA, and
    /// removes duplicate records. It supports the model's typed RDATA and
    /// raw DS/DNSKEY/NSEC/NSEC3 records; other raw types are rejected because their
    /// canonical form may require type-specific processing. This method does
    /// not check signature time, signer authority, or cryptography.
    pub fn signed_data(
        &self,
        owner: &Name,
        class: Class,
        rrset: &[ResourceRecord],
    ) -> Result<Vec<u8>, CanonicalError> {
        if rrset.is_empty() {
            return Err(CanonicalError::EmptySet);
        }
        if class.to_u16() == 0 {
            return Err(CanonicalError::InvalidRecord);
        }
        let labels: Vec<_> = owner.labels().collect();
        let signed_labels = usize::from(self.labels);
        if signed_labels > labels.len() {
            return Err(CanonicalError::InvalidLabels);
        }
        let mut canonical_owner = Vec::new();
        if signed_labels < labels.len() {
            canonical_owner.extend_from_slice(&[1, b'*']);
        }
        for label in &labels[labels.len() - signed_labels..] {
            canonical_owner.push(label.len() as u8);
            canonical_owner.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        canonical_owner.push(0);

        let mut records = Vec::with_capacity(rrset.len());
        for rr in rrset {
            if rr.name != *owner
                || rr.class != class
                || rr.rtype.to_u16() != self.type_covered
                || rr.rdata.record_type().to_u16() != self.type_covered
            {
                return Err(CanonicalError::InvalidRecord);
            }
            let mut data = Vec::new();
            canonical_rdata(&rr.rdata, &mut data)?;
            if data.len() > usize::from(u16::MAX) {
                return Err(CanonicalError::DataTooLong);
            }
            records.push(data);
        }
        records.sort_unstable();
        records.dedup();

        let mut output = Vec::new();
        output.extend_from_slice(&self.type_covered.to_be_bytes());
        output.extend_from_slice(&[self.algorithm, self.labels]);
        output.extend_from_slice(&self.original_ttl.to_be_bytes());
        output.extend_from_slice(&self.expiration.to_be_bytes());
        output.extend_from_slice(&self.inception.to_be_bytes());
        output.extend_from_slice(&self.key_tag.to_be_bytes());
        canonical_name(&self.signer, &mut output);
        for data in records {
            output.extend_from_slice(&canonical_owner);
            output.extend_from_slice(&self.type_covered.to_be_bytes());
            output.extend_from_slice(&class.to_u16().to_be_bytes());
            output.extend_from_slice(&self.original_ttl.to_be_bytes());
            output.extend_from_slice(&(data.len() as u16).to_be_bytes());
            output.extend_from_slice(&data);
        }
        Ok(output)
    }

    /// Verifies an RRSIG over a supported RRset using `verifier`.
    ///
    /// This checks the DNSKEY owner against the signer name, zone-key flag,
    /// protocol, algorithm, key tag, signer ancestry and cryptographic
    /// signature. It does **not** authenticate the DNSKEY or DS, check the
    /// signature's validity period, establish a trust chain, or validate a
    /// DNS response. Callers must perform those checks separately.
    pub fn verify(
        &self,
        verifier: &(impl SignatureVerifier + ?Sized),
        key_owner: &Name,
        key: &Dnskey<'_>,
        owner: &Name,
        class: Class,
        rrset: &[ResourceRecord],
    ) -> Result<(), SignatureError> {
        if *key_owner != self.signer
            || !owner.ends_with(&self.signer)
            || usize::from(self.labels) < self.signer.label_count()
            || key.flags() & 0x0100 == 0
            || key.protocol() != 3
            || key.algorithm() != self.algorithm
            || key.key_tag() != Some(self.key_tag)
        {
            return Err(SignatureError::InvalidKey);
        }
        let data = self
            .signed_data(owner, class, rrset)
            .map_err(SignatureError::Canonical)?;
        verifier
            .verify(self.algorithm, key.public_key(), &data, self.signature)
            .map_err(SignatureError::Crypto)
    }

    /// Checks the validity window and verifies the signature.
    ///
    /// `now` is Unix time in seconds modulo 2³². Like [`Self::verify`],
    /// this does not authenticate the DNSKEY or establish a trust chain.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_at(
        &self,
        verifier: &(impl SignatureVerifier + ?Sized),
        key_owner: &Name,
        key: &Dnskey<'_>,
        owner: &Name,
        class: Class,
        rrset: &[ResourceRecord],
        now: u32,
    ) -> Result<(), SignatureError> {
        if !self.valid_at(now) {
            return Err(SignatureError::OutsideValidityPeriod);
        }
        self.verify(verifier, key_owner, key, owner, class, rrset)
    }
}

/// Failure to cryptographically check a supported DNSSEC signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// The signature is not currently valid or its time window is ambiguous.
    OutsideValidityPeriod,
    /// The DNSKEY or signer identity does not match the RRSIG.
    InvalidKey,
    /// The covered RRset cannot be canonicalized.
    Canonical(CanonicalError),
    /// The cryptographic backend rejected the algorithm, key, or signature.
    Crypto(CryptoError),
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC signature check failed: {self:?}")
    }
}

impl std::error::Error for SignatureError {}
