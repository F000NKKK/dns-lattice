//! Restricted exact-name NSEC3 NODATA proof.

use super::{
    Nsec3,
    hash::{Nsec3HashError, Nsec3Hasher},
};
use crate::dnssec::{
    Dnskey, Rrsig,
    crypto::{DsDigest, SignatureVerifier},
    delegation::{DelegationProof, PositiveAnswerError, PositiveAnswerProof},
};
use crate::{Class, Name, RData, RecordType, ResourceRecord};

/// A caller-supplied exact-name NSEC3 NODATA proof.
///
/// The caller must establish all zone cuts and final zone authority, trust
/// the anchor and crypto backends, interpret the full response and bound
/// negative caching. DS queries, delegation points, opt-out, wildcard and
/// alias proofs are deliberately excluded; this is not a complete validator.
pub struct Nsec3NodataProof<'a> {
    /// Delegations from the trusted anchor to the signing zone.
    pub chain: &'a [DelegationProof<'a>],
    /// Original query name before hashing.
    pub query_name: &'a Name,
    /// Original query type.
    pub query_type: RecordType,
    /// Exactly one NSEC3 record.
    pub rrset: &'a [ResourceRecord],
    /// Signature covering the NSEC3 RRset.
    pub signature: &'a Rrsig<'a>,
}

/// Why an exact-name NSEC3 NODATA check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nsec3NodataError {
    /// Unsupported question, malformed record, flags or hash length.
    InvalidInput,
    /// The zone chain or NSEC3 signature did not authenticate.
    Authentication(PositiveAnswerError),
    /// NSEC3 hashing failed or exceeded the caller's work limit.
    Hash(Nsec3HashError),
    /// The signed owner hash does not match the original question.
    NameMismatch,
    /// The bitmap indicates the requested type, CNAME or a delegation.
    TypeOrDelegationExists,
}

impl std::fmt::Display for Nsec3NodataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NSEC3 NODATA proof failed: {self:?}")
    }
}
impl std::error::Error for Nsec3NodataError {}

impl Nsec3NodataProof<'_> {
    /// Verifies one exact-match signed NSEC3, with an explicit hash work limit.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        hasher: &(impl Nsec3Hasher + ?Sized),
        max_iterations: u16,
        now: u32,
    ) -> Result<(), Nsec3NodataError> {
        let ty = self.query_type.to_u16();
        if ty == 0 || ty == 41 || ty == 43 || (249..=255).contains(&ty) {
            return Err(Nsec3NodataError::InvalidInput);
        }
        let [record] = self.rrset else {
            return Err(Nsec3NodataError::InvalidInput);
        };
        let RData::Unknown { rtype: 50, data } = &record.rdata else {
            return Err(Nsec3NodataError::InvalidInput);
        };
        let nsec = Nsec3::parse(data).ok_or(Nsec3NodataError::InvalidInput)?;
        if nsec.flags() != 0 {
            return Err(Nsec3NodataError::InvalidInput);
        }
        let zone = self
            .chain
            .last()
            .map_or(anchor_zone, |step| step.child_zone);
        if !self.query_name.ends_with(zone) {
            return Err(Nsec3NodataError::InvalidInput);
        }
        let owner_hash = nsec
            .owner_hash(&record.name, zone)
            .ok_or(Nsec3NodataError::InvalidInput)?;
        PositiveAnswerProof {
            chain: self.chain,
            query_name: &record.name,
            query_type: RecordType::Other(50),
            rrset: self.rrset,
            signature: self.signature,
        }
        .verify(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )
        .map_err(Nsec3NodataError::Authentication)?;
        let query_hash = nsec
            .hash_name(self.query_name, hasher, max_iterations)
            .map_err(Nsec3NodataError::Hash)?;
        if query_hash != owner_hash {
            return Err(Nsec3NodataError::NameMismatch);
        }
        if nsec.contains_type(ty)
            || nsec.contains_type(5)
            || (nsec.contains_type(2) && !nsec.contains_type(6))
        {
            return Err(Nsec3NodataError::TypeOrDelegationExists);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;
