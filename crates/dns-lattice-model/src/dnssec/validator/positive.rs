//! Authenticating one RRset with DNSKEYs the caller/chain already trusts.

use crate::dnssec::config::{DnssecAlgorithm, DnssecConfig};
use crate::dnssec::crypto::{CryptoError, SignatureVerifier};
use crate::dnssec::{Dnskey, Rrsig, SignatureError};
use crate::{Class, Name, RData, ResourceRecord};

use super::budget::Budget;
use super::chain::{candidate_keys, charge_key, signature_error};
use super::limits::MAX_KEY_CANDIDATES;
use super::{
    MAX_RRSIGS_PER_RRSET, ValidationEvidence, ValidationReason, ValidationResult, ValidationState,
};

/// The authenticated lifetime of one RRset.
pub(super) struct Authenticated<'a> {
    /// One verified RRSIG over the RRset.
    pub(super) signature: Rrsig<'a>,
    /// Tightest lifetime across the RRset, every verified RRSIG and the chain.
    pub(super) ttl: Option<u32>,
}

/// Which trusted keys may authenticate an RRset.
pub(super) struct VerifiedKeys<'a> {
    /// Final authenticated zone; RRSIG signers must equal it.
    pub(super) zone: &'a Name,
    /// Final-zone DNSKEY RRset, or `None` when a direct anchor signs.
    pub(super) keys: Option<&'a [ResourceRecord]>,
    /// Parsed direct anchor key when the chain is empty.
    pub(super) direct: Option<Dnskey<'a>>,
    /// Required DNS class.
    pub(super) class: Class,
}

impl<'a> VerifiedKeys<'a> {
    /// Derives the key selector from supplied evidence.
    pub(super) fn from_evidence(evidence: &ValidationEvidence<'a>) -> Self {
        let (zone, keys) = evidence
            .chain
            .last()
            .map_or((evidence.anchor_zone, None), |step| {
                (step.child_zone, Some(step.dnskey_rrset))
            });
        Self {
            zone,
            keys,
            direct: Some(*evidence.anchor_key),
            class: evidence.anchor_class,
        }
    }
}

fn uniform(rrset: &[ResourceRecord], owner: &Name, class: Class, covered: u16) -> bool {
    !rrset.is_empty()
        && rrset.iter().all(|rr| {
            rr.name == *owner
                && rr.class == class
                && rr.rtype.to_u16() == covered
                && rr.rdata.record_type().to_u16() == covered
        })
}

/// Parses the RRSIG records among `signatures`, requiring uniform shape.
fn parse_signatures<'a>(
    signatures: &'a [ResourceRecord],
    owner: &Name,
    class: Class,
) -> Result<Vec<(Rrsig<'a>, u32)>, ValidationResult> {
    if signatures.len() > MAX_RRSIGS_PER_RRSET {
        return Err(ValidationResult::new(
            ValidationState::Bogus,
            ValidationReason::InvalidEvidence,
        ));
    }
    let mut parsed = Vec::with_capacity(signatures.len());
    for record in signatures {
        if record.name != *owner
            || record.class != class
            || record.rtype.to_u16() != 46
            || record.rdata.record_type().to_u16() != 46
        {
            return Err(ValidationResult::new(
                ValidationState::Bogus,
                ValidationReason::InvalidEvidence,
            ));
        }
        let RData::Unknown { rtype: 46, data } = &record.rdata else {
            return Err(ValidationResult::new(
                ValidationState::Bogus,
                ValidationReason::InvalidEvidence,
            ));
        };
        let signature = Rrsig::parse(data).ok_or_else(|| {
            ValidationResult::new(ValidationState::Bogus, ValidationReason::InvalidEvidence)
        })?;
        parsed.push((signature, record.ttl));
    }
    Ok(parsed)
}

/// Candidate DNSKEYs for `signature`, enforcing the collision cap.
fn keys_for<'a>(
    keys: &VerifiedKeys<'a>,
    signature: &Rrsig<'_>,
) -> Result<Vec<Dnskey<'a>>, ValidationResult> {
    match keys.keys {
        None => Ok(keys.direct.into_iter().collect()),
        Some(rrset) => {
            let (count, candidates) = candidate_keys(rrset, signature.algorithm, signature.key_tag);
            if count > MAX_KEY_CANDIDATES {
                return Err(ValidationResult::new(
                    ValidationState::Bogus,
                    ValidationReason::InvalidEvidence,
                ));
            }
            Ok(candidates.collect())
        }
    }
}

/// Authenticates `rrset` at `owner` covering `covered` with the trusted keys.
///
/// At most [`MAX_RRSIGS_PER_RRSET`] signatures and [`MAX_KEY_CANDIDATES`]
/// DNSKEY collisions are examined. No signature that verifies, but a
/// signature whose key matched and failed cryptographically, yields `Bogus`;
/// missing matching material yields `Indeterminate`.
#[allow(clippy::too_many_arguments)]
pub(super) fn authenticate_rrset<'a>(
    keys: &VerifiedKeys<'a>,
    owner: &Name,
    covered: u16,
    rrset: &'a [ResourceRecord],
    signatures: &'a [ResourceRecord],
    now: u32,
    config: &DnssecConfig,
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
) -> Result<Authenticated<'a>, ValidationResult> {
    budget
        .charge_records(rrset.len() + signatures.len())
        .map_err(ValidationResult::from)?;
    budget
        .charge_bytes(rrset.iter().map(super::budget::rdata_len).sum())
        .map_err(ValidationResult::from)?;
    let class = rrset.first().map_or(keys.class, |rr| rr.class);
    if !uniform(rrset, owner, class, covered) {
        return Err(ValidationResult::new(
            ValidationState::Bogus,
            ValidationReason::InvalidEvidence,
        ));
    }
    let parsed = parse_signatures(signatures, owner, class)?;
    let ttls: Vec<u32> = rrset.iter().map(|rr| rr.ttl).collect();
    let mut ttl: Option<u32> = None;
    let mut first: Option<Rrsig<'a>> = None;
    let mut failed = false;
    for (signature, signature_ttl) in parsed {
        if signature.type_covered != covered || signature.signer != *keys.zone {
            continue;
        }
        let candidates = keys_for(keys, &signature)?;
        for key in candidates {
            let algorithm = DnssecAlgorithm::from_code(key.algorithm());
            charge_key(algorithm, config, budget)?;
            match signature.verify(verifier, keys.zone, &key, owner, class, rrset) {
                Ok(()) => {
                    if signature.valid_at(now)
                        && let Some(bound) = signature.authenticated_ttl(now, signature_ttl, &ttls)
                    {
                        ttl = Some(ttl.map_or(bound, |current: u32| current.min(bound)));
                        if first.is_none() {
                            first = Some(signature.clone());
                        }
                    } else {
                        // The key matched and the signature verified, but the
                        // validity window rejects it: authenticated yet invalid.
                        failed = true;
                    }
                }
                Err(SignatureError::InvalidKey) => {}
                Err(SignatureError::Canonical(_)) => {
                    return Err(ValidationResult::new(
                        ValidationState::Bogus,
                        ValidationReason::InvalidEvidence,
                    ));
                }
                Err(_) => failed = true,
            }
        }
    }
    let Some(first) = first else {
        return Err(if failed {
            signature_error(SignatureError::Crypto(CryptoError::InvalidSignature))
        } else {
            ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::IncompleteEvidence,
            )
        });
    };
    Ok(Authenticated {
        signature: first,
        ttl,
    })
}
