//! Positive answer validation: direct RRsets, CNAME chains, DNAME synthesis
//! and wildcard-expanded answers.
//!
//! The answer section is walked as an ordered alias chain. Each step must be
//! a single RRset for its name, authenticated by the supplied chain (or the
//! configured anchor), with at most [`MAX_ALIASES`] aliases. DNAME RDATA is
//! decoded strictly before any substitution. Wildcard expansion is accepted
//! only when the RRSIG label count is strictly smaller than the owner's label
//! count and the expanded name ends with the signing zone.

use crate::RData;
use crate::dnssec::config::DnssecConfig;
use crate::dnssec::crypto::{DsDigest, SignatureVerifier};
use crate::dnssec::dname::DnameTarget;
use crate::{Message, Name, Question, ResourceRecord};

use super::budget::Budget;
use super::denial::wildcard_closer;
use super::limits::MAX_ALIASES;
use super::positive::{VerifiedKeys, authenticate_rrset};
use super::{
    NegativeProof, ValidationEvidence, ValidationReason, ValidationResult, ValidationState,
};

fn bogus(reason: ValidationReason) -> ValidationResult {
    ValidationResult::new(ValidationState::Bogus, reason)
}

fn indeterminate(reason: ValidationReason) -> ValidationResult {
    ValidationResult::new(ValidationState::Indeterminate, reason)
}

/// Records with this owner and numeric type.
fn rrset<'a>(answers: &'a [ResourceRecord], name: &Name, rtype: u16) -> Vec<&'a ResourceRecord> {
    answers
        .iter()
        .filter(|rr| rr.name == *name && rr.rtype.to_u16() == rtype)
        .collect()
}

/// RRSIG records with this owner.
fn signatures<'a>(answers: &'a [ResourceRecord], name: &Name) -> Vec<&'a ResourceRecord> {
    rrset(answers, name, 46)
}

fn clone_all(records: &[&ResourceRecord]) -> Vec<ResourceRecord> {
    records.iter().map(|rr| (*rr).clone()).collect()
}

/// Owned facts about a verified RRset step.
struct Step {
    /// Tightest authenticated lifetime for this step.
    ttl: Option<u32>,
    /// RRSIG label count used to detect wildcard expansion.
    labels: u8,
    /// Expanded (presented) owner label count.
    owner_labels: usize,
}

impl Step {
    fn is_wildcard(&self) -> bool {
        usize::from(self.labels) < self.owner_labels
    }
}

/// Authenticates `records` at `name` covering `covered`, rejecting an RRset
/// whose signature claims more labels than the owner has.
#[allow(clippy::too_many_arguments)]
fn authenticate<'a>(
    keys: &VerifiedKeys<'a>,
    name: &Name,
    records: &[&'a ResourceRecord],
    covered: u16,
    answers: &'a [ResourceRecord],
    now: u32,
    config: &DnssecConfig,
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
) -> Result<Step, ValidationResult> {
    if !name.ends_with(keys.zone) {
        return Err(bogus(ValidationReason::WrongSignerHint));
    }
    let owned = clone_all(records);
    let owned_signatures = clone_all(&signatures(answers, name));
    // Detect a signature that names another zone: per DL-A-33 a wrong signer
    // is Bogus, not Indeterminate, while missing signatures stay Indeterminate.
    let foreign_signer = owned_signatures.iter().any(|record| {
        matches!(&record.rdata, RData::Unknown { rtype: 46, data }
            if crate::dnssec::Rrsig::parse(data).is_some_and(|sig| sig.signer != *keys.zone))
    });
    let accepted = match authenticate_rrset(
        keys,
        name,
        covered,
        &owned,
        &owned_signatures,
        now,
        config,
        verifier,
        budget,
    ) {
        Ok(accepted) => accepted,
        Err(_) if foreign_signer => {
            return Err(ValidationResult::new(
                ValidationState::Bogus,
                ValidationReason::WrongSignerHint,
            ));
        }
        Err(result) => return Err(result),
    };
    if usize::from(accepted.signature.labels) > name.label_count() {
        return Err(bogus(ValidationReason::InvalidEvidence));
    }
    Ok(Step {
        ttl: accepted.ttl,
        labels: accepted.signature.labels,
        owner_labels: name.label_count(),
    })
}

/// Requires the closest-match wildcard denial when the signature expanded a
/// wildcard owner, and returns the answer lifetime (no wildcard ⇒ the
/// authenticated TTL as-is).
#[allow(clippy::too_many_arguments)]
fn answer_ttl(
    response: &Message,
    authentic: &Step,
    name: &Name,
    proofs: Option<&NegativeProof<'_>>,
    evidence: &ValidationEvidence<'_>,
    config: &DnssecConfig,
    digests: &[&dyn crate::dnssec::crypto::DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: Option<&(impl crate::dnssec::nsec3::hash::Nsec3Hasher + ?Sized)>,
    budget: &mut Budget,
) -> Result<u32, ValidationResult> {
    let ttl = authentic
        .ttl
        .ok_or_else(|| indeterminate(ValidationReason::IncompleteEvidence))?;
    if !authentic.is_wildcard() {
        return Ok(ttl);
    }
    let Some(proofs) = proofs else {
        return Err(indeterminate(ValidationReason::IncompleteEvidence));
    };
    let Some(hasher) = hasher else {
        return Err(indeterminate(ValidationReason::IncompleteEvidence));
    };
    let closer = wildcard_closer(
        response,
        evidence,
        proofs,
        name,
        authentic.labels,
        config,
        digests,
        verifier,
        hasher,
        budget,
    )?;
    Ok(ttl.min(closer))
}

/// Validates the positive answer section and returns its lifetime.
///
/// `proofs`, when present, must supply the closest-match denial for any
/// wildcard-expanded step (RFC 4035 §5.3.4); a wildcard answer without that
/// proof is `Indeterminate`, never `Secure`. A duplicated alias record at one
/// owner (two CNAME or two DNAME records) is rejected deterministically as
/// `Bogus`.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_positive(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    proofs: Option<&NegativeProof<'_>>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl crate::dnssec::nsec3::hash::Nsec3Hasher + ?Sized),
    budget: &mut Budget,
) -> Result<u32, ValidationResult> {
    let keys = VerifiedKeys::from_evidence(evidence);
    if response.answers.is_empty() {
        return Err(indeterminate(ValidationReason::IncompleteEvidence));
    }
    let qtype = question.qtype.to_u16();
    if qtype == 46 || qtype == 50 {
        return Err(indeterminate(ValidationReason::UnsupportedQuery));
    }
    let mut name = question.name.clone();
    let mut ttl = u32::MAX;
    for hop in 0..=MAX_ALIASES {
        let cname = rrset(&response.answers, &name, 5);
        if !cname.is_empty() {
            if cname.len() > 1 {
                return Err(bogus(ValidationReason::InvalidEvidence));
            }
            let authentic = authenticate(
                &keys,
                &name,
                &cname,
                5,
                &response.answers,
                evidence.now,
                config,
                verifier,
                budget,
            )?;
            let auth = answer_ttl(
                response,
                &authentic,
                &name,
                proofs,
                evidence,
                config,
                digests,
                verifier,
                Some(hasher),
                budget,
            )?;
            if qtype == 5 {
                return Ok(auth);
            }
            if hop == MAX_ALIASES {
                return Err(indeterminate(ValidationReason::AliasLimitExceeded));
            }
            match &cname[0].rdata {
                RData::Cname(target) => {
                    name = target.clone();
                    ttl = ttl.min(auth);
                    continue;
                }
                _ => return Err(bogus(ValidationReason::InvalidEvidence)),
            }
        }
        let direct = rrset(&response.answers, &name, qtype);
        if !direct.is_empty() {
            let authentic = authenticate(
                &keys,
                &name,
                &direct,
                qtype,
                &response.answers,
                evidence.now,
                config,
                verifier,
                budget,
            )?;
            let auth = answer_ttl(
                response,
                &authentic,
                &name,
                proofs,
                evidence,
                config,
                digests,
                verifier,
                Some(hasher),
                budget,
            )?;
            return Ok(ttl.min(auth));
        }
        match dname_step(
            &response.answers,
            &name,
            &keys,
            evidence.now,
            config,
            verifier,
            budget,
        )? {
            Some(next) => {
                if hop == MAX_ALIASES {
                    return Err(indeterminate(ValidationReason::AliasLimitExceeded));
                }
                name = next;
            }
            None => return Err(indeterminate(ValidationReason::InvalidResponse)),
        }
    }
    Err(indeterminate(ValidationReason::AliasLimitExceeded))
}

/// Finds a signed DNAME strictly above `name` and returns the synthesized
/// name, or `None` for an unrelated DNAME.
#[allow(clippy::too_many_arguments)]
fn dname_step<'a>(
    answers: &'a [ResourceRecord],
    name: &Name,
    keys: &VerifiedKeys<'a>,
    now: u32,
    config: &DnssecConfig,
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
) -> Result<Option<Name>, ValidationResult> {
    let mut owners = Vec::new();
    for record in answers {
        if record.rtype.to_u16() == 39 && !owners.contains(&record.name) {
            owners.push(record.name.clone());
        }
    }
    for owner in owners {
        if owner.label_count() >= name.label_count() || !name.ends_with(&owner) {
            continue;
        }
        let records = rrset(answers, &owner, 39);
        if records.len() > 1 {
            return Err(bogus(ValidationReason::InvalidEvidence));
        }
        let _ = authenticate(
            keys, &owner, &records, 39, answers, now, config, verifier, budget,
        )?;
        let target = match &records[0].rdata {
            RData::Unknown { rtype: 39, data } => {
                DnameTarget::parse(data).ok_or_else(|| bogus(ValidationReason::InvalidEvidence))?
            }
            _ => return Err(bogus(ValidationReason::InvalidEvidence)),
        };
        let mut prefix: Vec<Vec<u8>> = name
            .labels()
            .take(name.label_count() - owner.label_count())
            .map(<[u8]>::to_vec)
            .collect();
        prefix.extend(target.name().labels().map(<[u8]>::to_vec));
        let mut scratch = Vec::new();
        let synthesized = Name(prefix);
        crate::message::encode_name(&synthesized, &mut scratch)
            .map_err(|_| bogus(ValidationReason::InvalidEvidence))?;
        return Ok(Some(synthesized));
    }
    Ok(None)
}
