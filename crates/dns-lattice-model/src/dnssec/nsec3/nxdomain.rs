//! Restricted NSEC3 NXDOMAIN proofs without opt-out.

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

/// One signed NSEC3 RRset and its supplied chain to a trusted key.
#[derive(Clone, Copy)]
pub struct SignedNsec3<'a> {
    /// Delegations from the trusted anchor to the NSEC3 signing zone.
    pub chain: &'a [DelegationProof<'a>],
    /// Exactly one NSEC3 record.
    pub rrset: &'a [ResourceRecord],
    /// Signature for the NSEC3 RRset.
    pub signature: &'a Rrsig<'a>,
}

/// A supplied NSEC3 closest-encloser and NXDOMAIN proof.
///
/// The closest encloser may be an empty nonterminal. All three records must
/// share the same zone and hash parameters. Opt-out is deliberately rejected.
/// The caller must establish all zone cuts, final authority, trust anchor,
/// aliases, response code and negative-cache lifetime. No I/O is performed.
pub struct Nsec3NxdomainProof<'a> {
    /// Original query name.
    pub query_name: &'a Name,
    /// Closest existing ancestor, as determined by the caller.
    pub closest_encloser: &'a Name,
    /// Signed NSEC3 matching the closest encloser hash.
    pub encloser: SignedNsec3<'a>,
    /// Signed NSEC3 covering the next-closer hash.
    pub next_closer: SignedNsec3<'a>,
    /// Signed NSEC3 covering the wildcard hash.
    pub wildcard: SignedNsec3<'a>,
}

/// Why a restricted NSEC3 NXDOMAIN proof failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nsec3NxdomainError {
    /// Invalid question, record, owner, flags, parameters or delegation.
    InvalidInput,
    /// Signature or positive chain authentication failed.
    Authentication(PositiveAnswerError),
    /// The name hash could not be computed within the work limit.
    Hash(Nsec3HashError),
    /// A hash did not match or fall in the required open interval.
    NotCovered,
}

impl std::fmt::Display for Nsec3NxdomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NSEC3 NXDOMAIN proof failed: {self:?}")
    }
}
impl std::error::Error for Nsec3NxdomainError {}

impl Nsec3NxdomainProof<'_> {
    /// Verifies all supplied records and the three closest-encloser checks.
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
    ) -> Result<(), Nsec3NxdomainError> {
        let zone = self
            .encloser
            .chain
            .last()
            .map_or(anchor_zone, |step| step.child_zone);
        if !self.closest_encloser.ends_with(zone)
            || !self.query_name.ends_with(self.closest_encloser)
            || self.query_name.label_count() <= self.closest_encloser.label_count()
        {
            return Err(Nsec3NxdomainError::InvalidInput);
        }
        #[allow(clippy::too_many_arguments)]
        fn authenticate<'a>(
            signed: &'a SignedNsec3<'_>,
            zone: &Name,
            anchor_zone: &Name,
            anchor_key: &Dnskey<'_>,
            anchor_class: Class,
            digests: &[&dyn DsDigest],
            verifier: &(impl SignatureVerifier + ?Sized),
            now: u32,
        ) -> Result<(Nsec3<'a>, Vec<u8>), Nsec3NxdomainError> {
            let record_zone = signed
                .chain
                .last()
                .map_or(anchor_zone, |step| step.child_zone);
            if zone != record_zone {
                return Err(Nsec3NxdomainError::InvalidInput);
            }
            let [record] = signed.rrset else {
                return Err(Nsec3NxdomainError::InvalidInput);
            };
            let RData::Unknown { rtype: 50, data } = &record.rdata else {
                return Err(Nsec3NxdomainError::InvalidInput);
            };
            let nsec = Nsec3::parse(data).ok_or(Nsec3NxdomainError::InvalidInput)?;
            if nsec.flags() != 0 {
                return Err(Nsec3NxdomainError::InvalidInput);
            }
            let owner = nsec
                .owner_hash(&record.name, zone)
                .ok_or(Nsec3NxdomainError::InvalidInput)?;
            PositiveAnswerProof {
                chain: signed.chain,
                query_name: &record.name,
                query_type: RecordType::Other(50),
                rrset: signed.rrset,
                signature: signed.signature,
            }
            .verify(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(Nsec3NxdomainError::Authentication)?;
            Ok((nsec, owner))
        }
        let (encloser, encloser_owner) = authenticate(
            &self.encloser,
            zone,
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )?;
        let (next, next_owner) = authenticate(
            &self.next_closer,
            zone,
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )?;
        let (wildcard, wildcard_owner) = authenticate(
            &self.wildcard,
            zone,
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )?;
        for other in [next, wildcard] {
            if other.algorithm() != encloser.algorithm()
                || other.iterations() != encloser.iterations()
                || other.salt() != encloser.salt()
                || other.next_hash().len() != encloser.next_hash().len()
            {
                return Err(Nsec3NxdomainError::InvalidInput);
            }
        }
        if encloser.contains_type(39) || (encloser.contains_type(2) && !encloser.contains_type(6)) {
            return Err(Nsec3NxdomainError::InvalidInput);
        }
        let closest_hash = encloser
            .hash_name(self.closest_encloser, hasher, max_iterations)
            .map_err(Nsec3NxdomainError::Hash)?;
        let offset = self.query_name.label_count() - self.closest_encloser.label_count() - 1;
        let next_name = Name(self.query_name.0[offset..].to_vec());
        let mut labels = vec![vec![b'*']];
        labels.extend(self.closest_encloser.0.iter().cloned());
        let wildcard_name = Name(labels);
        crate::message::encode_name(&wildcard_name, &mut Vec::new())
            .map_err(|_| Nsec3NxdomainError::InvalidInput)?;
        let next_hash = next
            .hash_name(&next_name, hasher, max_iterations)
            .map_err(Nsec3NxdomainError::Hash)?;
        let wildcard_hash = wildcard
            .hash_name(&wildcard_name, hasher, max_iterations)
            .map_err(Nsec3NxdomainError::Hash)?;
        if closest_hash != encloser_owner
            || next.covers_hash(&next_owner, &next_hash) != Some(true)
            || wildcard.covers_hash(&wildcard_owner, &wildcard_hash) != Some(true)
        {
            return Err(Nsec3NxdomainError::NotCovered);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;
