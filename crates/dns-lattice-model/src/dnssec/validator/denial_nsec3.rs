//! NSEC3 denial helpers shared by NXDOMAIN, opt-out and wildcard validation.
//!
//! Every helper works on already-authenticated [`Proof`] values and enforces
//! the RFC 5155 §8.3 closest-encloser rule and §8.8 wildcard rule so a
//! parent-side delegation record cannot stand in as a closest encloser.

use crate::Name;
use crate::dnssec::config::DnssecConfig;
use crate::dnssec::nsec3::Nsec3;
use crate::dnssec::nsec3::hash::Nsec3Hasher;

use super::denial::{Proof, ProofValue, bogus, indeterminate};
use super::{ValidationReason, ValidationResult};

/// Checks the three NSEC3 relations for an NXDOMAIN proof relative to the
/// actual closest encloser.
#[allow(clippy::too_many_arguments)]
pub(super) fn nsec3_nxdomain(
    encloser: &Proof<'_>,
    next: &Proof<'_>,
    wildcard: &Proof<'_>,
    closest: &Name,
    next_name: &Name,
    wildcard_name: &Name,
    hasher: &(impl Nsec3Hasher + ?Sized),
    config: &DnssecConfig,
) -> Result<(), ValidationResult> {
    let (ProofValue::Nsec3(e), ProofValue::Nsec3(n), ProofValue::Nsec3(w)) =
        (&encloser.value, &next.value, &wildcard.value)
    else {
        return Err(bogus(ValidationReason::ConflictingProof));
    };
    if !nsec3_same_parameters(e, n) || !nsec3_same_parameters(e, w) {
        return Err(bogus(ValidationReason::ConflictingProof));
    }
    // RFC 5155 §8.3: the closest-encloser NSEC3 must not carry DNAME, and NS
    // may be set only with SOA. This blocks a parent-side delegation from
    // acting as a closest encloser inside a signed child zone.
    if !nsec3_closest_encloser_ok(e) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    let encloser_owner = e
        .owner_hash(encloser.owner, encloser.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let next_owner = n
        .owner_hash(next.owner, next.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let wildcard_owner = w
        .owner_hash(wildcard.owner, wildcard.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let closest_hash = nsec3_digest(e, closest, hasher, config)?;
    let next_hash = nsec3_digest(n, next_name, hasher, config)?;
    let wildcard_hash = nsec3_digest(w, wildcard_name, hasher, config)?;
    if closest_hash != encloser_owner {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    if n.covers_hash(&next_owner, &next_hash) != Some(true)
        || w.covers_hash(&wildcard_owner, &wildcard_hash) != Some(true)
    {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    Ok(())
}

pub(super) fn nsec3_same_parameters(left: &Nsec3<'_>, right: &Nsec3<'_>) -> bool {
    left.algorithm() == right.algorithm()
        && left.iterations() == right.iterations()
        && left.salt() == right.salt()
        && left.next_hash().len() == right.next_hash().len()
}

pub(super) fn nsec3_digest(
    nsec3: &Nsec3<'_>,
    name: &Name,
    hasher: &(impl Nsec3Hasher + ?Sized),
    config: &DnssecConfig,
) -> Result<Vec<u8>, ValidationResult> {
    nsec3
        .hash_name(name, hasher, config.nsec3_iterations)
        .map_err(|error| match error {
            crate::dnssec::nsec3::hash::Nsec3HashError::IterationLimit => {
                indeterminate(ValidationReason::Nsec3IterationsExceeded)
            }
            crate::dnssec::nsec3::hash::Nsec3HashError::UnsupportedAlgorithm => {
                indeterminate(ValidationReason::UnsupportedAlgorithm)
            }
            crate::dnssec::nsec3::hash::Nsec3HashError::InvalidDigestLength => {
                indeterminate(ValidationReason::InvalidEvidence)
            }
        })
}

/// Enforces the RFC 5155 §8.3 closest-encloser bitmap rule.
///
/// The closest-encloser NSEC3 must not set DNAME, and may set NS only when SOA
/// is also set. A parent-side delegation record (NS set, SOA clear) therefore
/// cannot stand in as a closest encloser, which would otherwise let parent
/// zone hashes authenticate names inside an existing signed child zone.
pub(super) fn nsec3_closest_encloser_ok(encloser: &Nsec3<'_>) -> bool {
    !encloser.contains_type(39) && !(encloser.contains_type(2) && !encloser.contains_type(6))
}

/// NSEC3 wildcard denial per RFC 5155 §8.8.
///
/// Requires an NSEC3 whose owner hash equals the closest-encloser hash and an
/// NSEC3 covering the next-closer hash. No record is needed for the wildcard
/// source itself.
pub(super) fn nsec3_wildcard(
    encloser: &Proof<'_>,
    next: &Proof<'_>,
    closest: &Name,
    next_name: &Name,
    hasher: &(impl Nsec3Hasher + ?Sized),
    config: &DnssecConfig,
) -> Result<(), ValidationResult> {
    let (ProofValue::Nsec3(e), ProofValue::Nsec3(n)) = (&encloser.value, &next.value) else {
        return Err(bogus(ValidationReason::ConflictingProof));
    };
    if !nsec3_same_parameters(e, n) || !nsec3_closest_encloser_ok(e) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    let encloser_owner = e
        .owner_hash(encloser.owner, encloser.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let next_owner = n
        .owner_hash(next.owner, next.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let closest_hash = nsec3_digest(e, closest, hasher, config)?;
    let next_hash = nsec3_digest(n, next_name, hasher, config)?;
    if closest_hash != encloser_owner {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    if n.covers_hash(&next_owner, &next_hash) != Some(true) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    Ok(())
}
