//! NSEC3 opt-out evidence for a caller-established delegation.

use super::{
    hash::{Nsec3HashError, Nsec3Hasher},
    nxdomain::{Nsec3NxdomainError, SignedNsec3, authenticate},
};
use crate::dnssec::{
    Dnskey,
    crypto::{DsDigest, SignatureVerifier},
};
use crate::{Class, Name};

/// NSEC3 opt-out evidence for a delegation established by the caller.
///
/// The caller must independently establish that `delegation` is an actual
/// delegation from the signing zone, establish all previous zone cuts and
/// authority, authenticate the trust anchor and interpret the response.
/// This verifies only the closest-encloser and opt-out interval evidence;
/// it does not discover NS records or perform complete DNSSEC validation.
pub struct OptOutDelegationProof<'a> {
    /// Caller-established delegated child name.
    pub delegation: &'a Name,
    /// Closest provable existing ancestor of the delegation.
    pub closest_encloser: &'a Name,
    /// NSEC3 matching the closest encloser.
    pub encloser: SignedNsec3<'a>,
    /// NSEC3 with opt-out covering the next closer name.
    pub next_closer: SignedNsec3<'a>,
}

/// Why NSEC3 opt-out delegation evidence failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptOutError {
    /// Invalid zone, names, record parameters, bitmap or opt-out flag.
    InvalidInput,
    /// An NSEC3 RRset or supplied chain failed authentication.
    Authentication(Nsec3NxdomainError),
    /// Hashing failed or exceeded the caller's work limit.
    Hash(Nsec3HashError),
    /// Closest-encloser hash did not match or next-closer was not covered.
    NotCovered,
}
impl std::fmt::Display for OptOutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NSEC3 opt-out proof failed: {self:?}")
    }
}
impl std::error::Error for OptOutError {}

impl OptOutDelegationProof<'_> {
    /// Authenticates the NSEC3 records and checks the opt-out evidence.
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
    ) -> Result<(), OptOutError> {
        let zone = self
            .encloser
            .chain
            .last()
            .map_or(anchor_zone, |step| step.child_zone);
        if !self.closest_encloser.ends_with(zone)
            || !self.delegation.ends_with(self.closest_encloser)
            || self.delegation.label_count() <= self.closest_encloser.label_count()
        {
            return Err(OptOutError::InvalidInput);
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
            true,
        )
        .map_err(OptOutError::Authentication)?;
        let (next, next_owner) = authenticate(
            &self.next_closer,
            zone,
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
            true,
        )
        .map_err(OptOutError::Authentication)?;
        if !next.opt_out()
            || encloser.algorithm() != next.algorithm()
            || encloser.iterations() != next.iterations()
            || encloser.salt() != next.salt()
            || encloser.next_hash().len() != next.next_hash().len()
            || encloser.contains_type(39)
            || (encloser.contains_type(2) && !encloser.contains_type(6))
        {
            return Err(OptOutError::InvalidInput);
        }
        let closest_hash = encloser
            .hash_name(self.closest_encloser, hasher, max_iterations)
            .map_err(OptOutError::Hash)?;
        let offset = self.delegation.label_count() - self.closest_encloser.label_count() - 1;
        let next_name = Name(self.delegation.0[offset..].to_vec());
        let next_hash = next
            .hash_name(&next_name, hasher, max_iterations)
            .map_err(OptOutError::Hash)?;
        if closest_hash != encloser_owner || next.covers_hash(&next_owner, &next_hash) != Some(true)
        {
            return Err(OptOutError::NotCovered);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;
