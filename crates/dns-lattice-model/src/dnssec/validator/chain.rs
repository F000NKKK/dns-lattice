//! Authentication of the shared supplied positive chain.
//!
//! The supplied chain is never trusted on its doc-comment word: each step is
//! verified here with its parent DS/DNSKEY and one caller-supplied digest
//! implementation chosen by RFC 4509 preference (strongest supported digest
//! first, independent of DS record order). Exhaustive key candidates and
//! NSEC3/trial work are charged before each verifier call.

use crate::dnssec::cache::{ChainTtlError, DelegationSignatureTtls, authenticated_chain_ttl};
use crate::dnssec::config::{DnssecAlgorithm, DnssecConfig, DsDigestType};
use crate::dnssec::crypto::{DsDigest, SignatureVerifier};
use crate::dnssec::delegation::DsAuthenticationError;
use crate::dnssec::delegation::{ChainError, DelegationError, DelegationProof};
use crate::dnssec::{Dnskey, DnskeyAuthenticationError, Ds, Rrsig, SignatureError};
use crate::{Name, RData, ResourceRecord};

use super::budget::Budget;
use super::limits::{MAX_CHAIN_ZONES, MAX_RRSIGS_PER_RRSET};
use super::{ValidationEvidence, ValidationReason, ValidationResult, ValidationState};

/// Caller-provided digest implementation for a digest type, if any.
fn digest_for<'d>(digest_type: u8, digests: &'d [&'d dyn DsDigest]) -> Option<&'d dyn DsDigest> {
    digests
        .iter()
        .copied()
        .find(|digest| digest.digest_type() == digest_type)
}

/// The DS records of one step that have a supported, accepted digest type.
fn usable_ds<'a>(rrset: &'a [ResourceRecord], config: &DnssecConfig) -> Vec<Ds<'a>> {
    rrset
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::Unknown { rtype: 43, data } => Ds::parse(data),
            _ => None,
        })
        .filter(|ds| {
            DsDigestType::from_code(ds.digest_type).is_some_and(|ty| config.accepts_digest(ty))
        })
        .collect()
}

/// Selects the strongest supported DS digest for a step (RFC 4509 §3).
///
/// Supported digest types are ranked SHA-384 > SHA-256 > SHA-1 regardless of
/// their position in the DS RRset. Returns the numeric type the caller's
/// `digests` slice must implement.
fn strongest_digest(ds: &[Ds<'_>]) -> Option<u8> {
    let rank = |code: u8| match DsDigestType::from_code(code) {
        Some(DsDigestType::Sha384) => 4,
        Some(DsDigestType::Sha256) => 3,
        Some(DsDigestType::Sha1) => 1,
        None => 0,
    };
    ds.iter()
        .map(|record| record.digest_type)
        .max_by_key(|code| rank(*code))
}

/// Maps a positive-chain failure to a coarse outcome.
pub(super) fn chain_error(error: ChainError) -> ValidationResult {
    let state = match error {
        ChainError::Delegation {
            error:
                DelegationError::Parent(DsAuthenticationError::Signature(_))
                | DelegationError::Child(DnskeyAuthenticationError::Signature(_))
                | DelegationError::Parent(DsAuthenticationError::WrongSigner)
                | DelegationError::Child(DnskeyAuthenticationError::NoMatchingKey),
            ..
        } => ValidationState::Bogus,
        ChainError::ParentZone { .. }
        | ChainError::ParentKey { .. }
        | ChainError::Class { .. }
        | ChainError::Empty
        | ChainError::DigestCount => ValidationState::Indeterminate,
        ChainError::Delegation {
            error:
                DelegationError::ClassMismatch
                | DelegationError::NoSupportedDs
                | DelegationError::Parent(_)
                | DelegationError::Child(_),
            ..
        } => ValidationState::Indeterminate,
    };
    let reason = match state {
        ValidationState::Bogus => ValidationReason::BrokenChain,
        _ => ValidationReason::IncompleteEvidence,
    };
    ValidationResult::new(state, reason)
}

/// Charges one key-candidate trial and rejects unsupported algorithms.
pub(super) fn charge_key(
    algorithm: Option<DnssecAlgorithm>,
    config: &DnssecConfig,
    budget: &mut Budget,
) -> Result<DnssecAlgorithm, ValidationResult> {
    budget.charge_work(1).map_err(ValidationResult::from)?;
    let algorithm = algorithm.ok_or_else(|| {
        ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::UnsupportedAlgorithm,
        )
    })?;
    if !config.accepts_algorithm(algorithm) {
        return Err(ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::UnsupportedAlgorithm,
        ));
    }
    Ok(algorithm)
}

/// Verifies the supplied chain from the configured anchor.
///
/// Every step must continue the previous zone and be signed by a key already
/// authenticated by the prior step (or the configured anchor). Each step's
/// DS/DNSKEY signatures and digest are checked before the next step is
/// accepted; the caller's `DelegationProof` fields are not trusted.
pub(super) fn verify_chain(
    evidence: &ValidationEvidence<'_>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
) -> Result<(), ValidationResult> {
    let chain = evidence.chain;
    if chain.is_empty() {
        return Ok(());
    }
    if chain.len() > MAX_CHAIN_ZONES {
        return Err(ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::IncompleteEvidence,
        ));
    }
    let mut parent_zone = evidence.anchor_zone;
    let mut parent_key = *evidence.anchor_key;
    let mut prior_keys: Option<&[ResourceRecord]> = None;
    for step in chain {
        if step.ds_rrset.is_empty() {
            return Err(ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::InvalidEvidence,
            ));
        }
        budget
            .charge_records(step.ds_rrset.len() + step.dnskey_rrset.len() + MAX_RRSIGS_PER_RRSET)
            .map_err(ValidationResult::from)?;
        let bytes: usize = step
            .ds_rrset
            .iter()
            .chain(step.dnskey_rrset)
            .map(super::budget::rdata_len)
            .sum();
        budget.charge_bytes(bytes).map_err(ValidationResult::from)?;
        // A non-anchor step's parent key must be one previously authenticated.
        if let Some(keys) = prior_keys
            && !keys
                .iter()
                .any(|rr| matches!(&rr.rdata, RData::Unknown { rtype: 48, data } if data == parent_key.wire()))
        {
            return Err(ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::IncompleteEvidence,
            ));
        }
        let ds = usable_ds(step.ds_rrset, config);
        let Some(digest_type) = strongest_digest(&ds) else {
            return Err(ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::UnsupportedDigest,
            ));
        };
        let digest = digest_for(digest_type, digests).ok_or_else(|| {
            ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::UnsupportedDigest,
            )
        })?;
        // Charge the child DS RRset signature and DNSKEY-signature trials
        // before running them; the DNSKEY RRset may hold several keys but only
        // candidates matching the RRSIG are verified by the helper.
        let key_candidates = matching_keys(step.dnskey_rrset, step.dnskey_signature);
        budget
            .charge_work(1 + key_candidates)
            .map_err(ValidationResult::from)?;
        let substep = DelegationProof {
            parent_zone,
            parent_key: &parent_key,
            child_zone: step.child_zone,
            ds_rrset: step.ds_rrset,
            ds_signature: step.ds_signature,
            dnskey_rrset: step.dnskey_rrset,
            dnskey_signature: step.dnskey_signature,
        };
        substep
            .verify(verifier, digest, evidence.now)
            .map_err(|error| chain_error(ChainError::Delegation { step: 0, error }))?;
        parent_zone = step.child_zone;
        parent_key = first_child_key(step.dnskey_rrset).ok_or_else(|| {
            ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::IncompleteEvidence,
            )
        })?;
        prior_keys = Some(step.dnskey_rrset);
    }
    Ok(())
}

/// Number of keys matching an RRSIG's algorithm and key tag.
fn matching_keys(keys: &[ResourceRecord], signature: &Rrsig<'_>) -> usize {
    candidate_keys(keys, signature.algorithm, signature.key_tag).0
}

/// First parseable DNSKEY in the RRset, used as the carried parent key.
fn first_child_key(keys: &[ResourceRecord]) -> Option<Dnskey<'static>> {
    keys.iter().find_map(|rr| match &rr.rdata {
        RData::Unknown { rtype: 48, data } => {
            Dnskey::parse(Box::leak(data.clone().into_boxed_slice()))
        }
        _ => None,
    })
}

/// Number of DNSKEYs in `keys` that could match `algorithm` and `key_tag`.
pub(super) fn candidate_keys<'a>(
    keys: &'a [ResourceRecord],
    algorithm: u8,
    key_tag: u16,
) -> (usize, impl Iterator<Item = Dnskey<'a>>) {
    let matches: Vec<Dnskey<'a>> = keys
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::Unknown { rtype: 48, data } => Dnskey::parse(data),
            _ => None,
        })
        .filter(|key| key.algorithm() == algorithm && key.key_tag() == Some(key_tag))
        .collect();
    (matches.len(), matches.into_iter())
}

/// Maps a raw signature error to a coarse outcome.
pub(super) fn signature_error(_error: SignatureError) -> ValidationResult {
    ValidationResult::new(ValidationState::Bogus, ValidationReason::InvalidSignature)
}

/// Verifies a supplied proof chain against the configured anchor, using the
/// same per-step checks as [`verify_chain`]. A proof's `chain` is thus
/// authenticated rather than trusted on its documentation.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_proof_chain(
    anchor_zone: &Name,
    anchor_key: &Dnskey<'_>,
    anchor_class: crate::Class,
    chain: &[DelegationProof<'_>],
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    now: u32,
    budget: &mut Budget,
) -> Result<(), ValidationResult> {
    let evidence = ValidationEvidence {
        chain,
        anchor_key,
        anchor_zone,
        anchor_class,
        chain_signature_ttls: &[],
        now,
    };
    verify_chain(&evidence, config, digests, verifier, budget)
}

/// Authenticated lifetime of the supplied chain including every step's DS and
/// DNSKEY RRSIG windows, using caller-supplied per-step RRSIG TTLs.
///
/// Returns `None` for an empty chain, and `Err` when a signature window is
/// invalid or the TTL list does not match the chain.
pub(super) fn chain_lifetime(
    chain: &[DelegationProof<'_>],
    signature_ttls: &[DelegationSignatureTtls],
    now: u32,
) -> Result<Option<u32>, ValidationResult> {
    if chain.is_empty() {
        return Ok(None);
    }
    authenticated_chain_ttl(chain, signature_ttls, now).map_err(chain_ttl_error)
}

/// Maps a chain lifetime failure to `Indeterminate`/`IncompleteEvidence`.
fn chain_ttl_error(_error: ChainTtlError) -> ValidationResult {
    ValidationResult::new(
        ValidationState::Indeterminate,
        ValidationReason::IncompleteEvidence,
    )
}
