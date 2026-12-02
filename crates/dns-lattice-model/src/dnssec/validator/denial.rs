//! Assembling and authenticating NSEC/NSEC3 denial evidence.
//!
//! Every proof record is authenticated here from the configured anchors using
//! the shared supplied chain; wildcard/NODATA/opt-out relations are then
//! evaluated against the authenticated NSEC/NSEC3 values. A proof is never
//! trusted on the caller's word: its owner, zone and signature must all check
//! out. Contradictory evidence is `Bogus`; records that fail to prove the
//! claimed relation are `Indeterminate` and are never reported as `Insecure`
//! except for authenticated DS absence and valid NSEC3 opt-out.

use crate::dnssec::config::DnssecConfig;
use crate::dnssec::crypto::{DsDigest, SignatureVerifier};
use crate::dnssec::nsec::Nsec;
use crate::dnssec::nsec3::Nsec3;
use crate::dnssec::nsec3::hash::Nsec3Hasher;
use crate::{Message, Name, Question, RData, RecordType, ResourceRecord};

use super::budget::{Budget, NSEC3_DIGEST_COST};
use super::denial_nsec3::{
    nsec3_closest_encloser_ok, nsec3_digest, nsec3_nxdomain, nsec3_same_parameters, nsec3_wildcard,
};
use super::limits::{MAX_CHAIN_ZONES, MAX_RRSIGS_PER_RRSET};
use super::positive::{VerifiedKeys, authenticate_rrset};
use super::{
    NegativeProof, NsecNodata, NsecNxdomain, SignedProof, ValidationEvidence, ValidationReason,
    ValidationResult, ValidationState,
};

/// A proof outcome: a real lifetime on success, or a terminal non-Secure result.
type ProofResult = Result<u32, ValidationResult>;

/// An authenticated NSEC or NSEC3 record.
pub(super) struct Proof<'a> {
    /// Owner name as supplied (the NSEC/NSEC3 owner).
    pub(super) owner: &'a Name,
    /// Signing zone the record was authenticated in.
    pub(super) zone: &'a Name,
    /// Parsed NSEC or NSEC3 value.
    pub(super) value: ProofValue<'a>,
    /// Signature-bound lifetime of the record.
    pub(super) ttl: Option<u32>,
}

pub(super) enum ProofValue<'a> {
    /// A signed NSEC record.
    Nsec(Nsec<'a>),
    /// A signed NSEC3 record.
    Nsec3(Nsec3<'a>),
}

pub(super) fn bogus(reason: ValidationReason) -> ValidationResult {
    ValidationResult::new(ValidationState::Bogus, reason)
}

pub(super) fn indeterminate(reason: ValidationReason) -> ValidationResult {
    ValidationResult::new(ValidationState::Indeterminate, reason)
}

fn incomplete() -> ValidationResult {
    indeterminate(ValidationReason::IncompleteEvidence)
}

fn final_zone<'a>(evidence: &ValidationEvidence<'a>) -> &'a Name {
    evidence
        .chain
        .last()
        .map_or(evidence.anchor_zone, |step| step.child_zone)
}

/// Rejects proof shapes that cannot be evaluated, before authentication.
pub(super) fn preflight_parameters(
    proofs: Option<&NegativeProof<'_>>,
    _config: &DnssecConfig,
) -> Result<(), ValidationResult> {
    let Some(proofs) = proofs else {
        return Ok(());
    };
    for proof in proof_list(proofs) {
        if proof.rrset.len() != 1 {
            return Err(bogus(ValidationReason::InvalidEvidence));
        }
        if proof.chain.len() > MAX_CHAIN_ZONES || proof.signatures.len() > MAX_RRSIGS_PER_RRSET {
            return Err(incomplete());
        }
    }
    Ok(())
}

/// Scans supplied NSEC3 parameters before any hashing or signature work.
pub(super) fn scan_proofs(
    proofs: Option<&NegativeProof<'_>>,
    config: &DnssecConfig,
    budget: &mut Budget,
) -> Result<(), ValidationResult> {
    let Some(proofs) = proofs else {
        return Ok(());
    };
    let list = proof_list(proofs);
    budget
        .charge_records(list.len())
        .map_err(ValidationResult::from)?;
    let mut uniform: Option<(u16, Vec<u8>, usize)> = None;
    for proof in list {
        let record = &proof.rrset[0];
        let RData::Unknown { rtype: 50, data } = &record.rdata else {
            continue;
        };
        let nsec3 = Nsec3::parse(data).ok_or_else(|| bogus(ValidationReason::InvalidEvidence))?;
        if nsec3.algorithm() != 1 {
            return Err(indeterminate(ValidationReason::UnsupportedAlgorithm));
        }
        if nsec3.iterations() > config.nsec3_iterations {
            return Err(indeterminate(ValidationReason::Nsec3IterationsExceeded));
        }
        let parameters = (
            nsec3.iterations(),
            nsec3.salt().to_vec(),
            nsec3.next_hash().len(),
        );
        match &uniform {
            None => uniform = Some(parameters),
            Some(existing) if *existing == parameters => {}
            Some(_) => return Err(bogus(ValidationReason::ConflictingProof)),
        }
        let digests = usize::from(nsec3.iterations()).saturating_add(1);
        budget
            .charge_work(digests.saturating_mul(NSEC3_DIGEST_COST))
            .map_err(ValidationResult::from)?;
    }
    Ok(())
}

/// Every signed proof carried by a negative proof value, in caller order.
fn proof_list<'a>(proofs: &'a NegativeProof<'a>) -> Vec<&'a SignedProof<'a>> {
    match proofs {
        NegativeProof::NsecNxdomain(NsecNxdomain::Apex {
            next_closer,
            wildcard,
        }) => vec![next_closer, wildcard],
        NegativeProof::NsecNxdomain(NsecNxdomain::Encloser {
            closest_encloser,
            next_closer,
            wildcard,
        }) => vec![closest_encloser, next_closer, wildcard],
        NegativeProof::NsecNodata(NsecNodata { nsec }) => vec![nsec],
        NegativeProof::Nsec3Nxdomain {
            encloser,
            next_closer,
            wildcard,
            ..
        } => vec![encloser, next_closer, wildcard],
        NegativeProof::Nsec3Nodata { proof } => vec![proof],
        NegativeProof::Nsec3OptOut {
            encloser,
            next_closer,
            ..
        } => vec![encloser, next_closer],
    }
}

/// Authenticates every proof in caller order.
///
/// The supplied `SignedProof.chain` is verified against the configured anchor
/// with the shared digest selection; a proof that is signed by a zone other
/// than the shared chain's final zone is rejected as inconsistent.
#[allow(clippy::too_many_arguments)]
fn authenticate<'a>(
    proofs: &'a NegativeProof<'a>,
    evidence: &ValidationEvidence<'a>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
) -> Result<Vec<Proof<'a>>, ValidationResult> {
    authenticate_list(
        &proof_list(proofs),
        evidence,
        config,
        digests,
        verifier,
        budget,
    )
}

/// Authenticates an explicit list of proofs (used when only some supplied
/// proofs are required, e.g. a wildcard closer-match that needs only the
/// next-closer denial).
#[allow(clippy::too_many_arguments)]
fn authenticate_list<'a>(
    proofs: &[&'a SignedProof<'a>],
    evidence: &ValidationEvidence<'a>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
) -> Result<Vec<Proof<'a>>, ValidationResult> {
    let keys = VerifiedKeys::from_evidence(evidence);
    // Authenticate each distinct supplied proof chain (by its final zone) so a
    // proof's `chain` is never merely trusted.
    let mut verified_zones: Vec<Name> = Vec::new();
    for &signed in proofs {
        let zone = signed
            .chain
            .last()
            .map_or(evidence.anchor_zone, |step| step.child_zone)
            .clone();
        if verified_zones.contains(&zone) {
            continue;
        }
        super::chain::verify_proof_chain(
            evidence.anchor_zone,
            evidence.anchor_key,
            evidence.anchor_class,
            signed.chain,
            config,
            digests,
            verifier,
            evidence.now,
            budget,
        )
        .map_err(|error| match error.state {
            ValidationState::Bogus => indeterminate(ValidationReason::BrokenChain),
            _ => error,
        })?;
        verified_zones.push(zone);
    }
    let mut out = Vec::new();
    for &signed in proofs {
        let record = &signed.rrset[0];
        let rtype = record.rtype.to_u16();
        let zone = signed
            .chain
            .last()
            .map_or(evidence.anchor_zone, |step| step.child_zone);
        if (rtype != 47 && rtype != 50) || zone != keys.zone {
            return Err(incomplete());
        }
        let auth = authenticate_rrset(
            &keys,
            &record.name,
            rtype,
            signed.rrset,
            signed.signatures,
            evidence.now,
            config,
            verifier,
            budget,
        )?;
        let value = match &record.rdata {
            RData::Unknown { rtype: 47, data } => ProofValue::Nsec(
                Nsec::parse(data).ok_or_else(|| bogus(ValidationReason::InvalidEvidence))?,
            ),
            RData::Unknown { rtype: 50, data } => ProofValue::Nsec3(
                Nsec3::parse(data).ok_or_else(|| bogus(ValidationReason::InvalidEvidence))?,
            ),
            _ => return Err(bogus(ValidationReason::InvalidEvidence)),
        };
        if let ProofValue::Nsec(nsec) = &value
            && !nsec.next_name().ends_with(zone)
        {
            return Err(incomplete());
        }
        out.push(Proof {
            owner: &record.name,
            zone,
            value,
            ttl: auth.ttl,
        });
    }
    Ok(out)
}

/// Drops `skip` leftmost labels of `name` and returns the remaining suffix.
fn suffix(name: &Name, skip: usize) -> Name {
    Name(name.labels().skip(skip).map(<[u8]>::to_vec).collect())
}

/// Returns the next-closer name strictly below `closest` towards `question`.
///
/// The closest encloser is an existing ancestor (possibly the zone apex). The
/// next-closer name is the ancestor of the question one label closer to it:
/// the question with the leftmost `question_labels - closest_labels - 1`
/// labels removed. Computed relative to the actual `closest`, never the
/// question's parent blindly.
fn next_closer(question: &Name, closest: &Name) -> Option<Name> {
    let q = question.label_count();
    let c = closest.label_count();
    if q <= c {
        return None;
    }
    Some(suffix(question, q - c - 1))
}

/// The wildcard name `*.closest`.
fn wildcard_below(closest: &Name) -> Option<Name> {
    let mut labels = vec![vec![b'*']];
    labels.extend(closest.labels().map(<[u8]>::to_vec));
    let name = Name(labels);
    let mut scratch = Vec::new();
    crate::message::encode_name(&name, &mut scratch).ok()?;
    Some(name)
}

/// Authenticated negative TTL from the SOA (TTL/MINIMUM), its signature and
/// the supplied proof lifetimes.
#[allow(clippy::too_many_arguments)]
fn negative_ttl(
    response: &Message,
    evidence: &ValidationEvidence<'_>,
    config: &DnssecConfig,
    verifier: &(impl SignatureVerifier + ?Sized),
    budget: &mut Budget,
    proof_ttls: &[u32],
) -> ProofResult {
    let keys = VerifiedKeys::from_evidence(evidence);
    let zone = final_zone(evidence);
    let soa: Vec<ResourceRecord> = response
        .authorities
        .iter()
        .filter(|rr| rr.name == *zone && rr.rtype == RecordType::Soa)
        .cloned()
        .collect();
    let signatures: Vec<ResourceRecord> = response
        .authorities
        .iter()
        .filter(|rr| rr.name == *zone && rr.rtype.to_u16() == 46)
        .cloned()
        .collect();
    if soa.is_empty() || signatures.is_empty() {
        return Err(incomplete());
    }
    let auth = authenticate_rrset(
        &keys,
        zone,
        RecordType::Soa.to_u16(),
        &soa,
        &signatures,
        evidence.now,
        config,
        verifier,
        budget,
    )?;
    let soa_ttl = auth.ttl.ok_or_else(incomplete)?;
    crate::dnssec::cache::authenticated_negative_ttl(&soa[0], soa_ttl, proof_ttls)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))
}

/// Outcome of a NODATA bitmap check: the type is absent, or absence is a
/// proven-absent DS at a delegation.
enum NodataKind {
    /// The queried type (and CNAME) is absent; a normal Secure NODATA.
    Absent,
    /// The queried type is DS and the name is a delegation without DS, so the
    /// path is provably unsigned (`Insecure`).
    NoDs,
}

/// Validates a NOERROR NODATA proof (plain NSEC or exact-match NSEC3).
///
/// For a `DS` question answered with authenticated NODATA at the delegation
/// name, the result is `Insecure` (`NoDsProof`) because the delegation is
/// proven unsigned; every other NODATA is `Secure`.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_nodata(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    proofs: &NegativeProof<'_>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl Nsec3Hasher + ?Sized),
    budget: &mut Budget,
) -> Result<(ValidationState, u32), ValidationResult> {
    if !response.answers.is_empty() {
        return Err(indeterminate(ValidationReason::InvalidResponse));
    }
    let zone = final_zone(evidence);
    let authenticated = authenticate(proofs, evidence, config, digests, verifier, budget)?;
    let [proof] = authenticated.as_slice() else {
        return Err(incomplete());
    };
    let (kind, ttl) = match (&proof.value, proofs) {
        (ProofValue::Nsec(nsec), NegativeProof::NsecNodata(_)) => {
            if proof.owner != &question.name || !question.name.ends_with(zone) {
                return Err(indeterminate(ValidationReason::InvalidEvidence));
            }
            (nsec_bitmap(question.qtype.to_u16(), nsec)?, proof.ttl)
        }
        (ProofValue::Nsec3(nsec3), NegativeProof::Nsec3Nodata { .. }) => {
            if nsec3.flags() != 0 {
                return Err(indeterminate(ValidationReason::InvalidEvidence));
            }
            let Some(owner) = nsec3.owner_hash(proof.owner, zone) else {
                return Err(indeterminate(ValidationReason::InvalidEvidence));
            };
            // Charge the question-name NSEC3 digest before hashing it.
            budget
                .charge_work(usize::from(config.nsec3_iterations).saturating_add(1))
                .map_err(ValidationResult::from)?;
            let Ok(query_hash) = nsec3.hash_name(&question.name, hasher, config.nsec3_iterations)
            else {
                return Err(indeterminate(ValidationReason::Nsec3IterationsExceeded));
            };
            if query_hash != owner {
                return Err(indeterminate(ValidationReason::InvalidEvidence));
            }
            (nsec3_bitmap(question.qtype.to_u16(), nsec3)?, proof.ttl)
        }
        _ => return Err(indeterminate(ValidationReason::InvalidResponse)),
    };
    let proof_ttl = ttl.ok_or_else(incomplete)?;
    let bound = negative_ttl(response, evidence, config, verifier, budget, &[proof_ttl])?;
    let state = match kind {
        NodataKind::Absent => ValidationState::Secure,
        NodataKind::NoDs => ValidationState::Insecure,
    };
    Ok((state, bound))
}

/// Classifies a NODATA NSEC bitmap for `qtype`.
fn nsec_bitmap(qtype: u16, nsec: &Nsec<'_>) -> Result<NodataKind, ValidationResult> {
    if nsec.contains_type(qtype) || nsec.contains_type(5) {
        return Err(bogus(ValidationReason::ConflictingProof));
    }
    classify_absence(qtype, nsec.contains_type(2), nsec.contains_type(6))
}

/// Classifies a NODATA NSEC3 bitmap for `qtype`.
fn nsec3_bitmap(qtype: u16, nsec3: &Nsec3<'_>) -> Result<NodataKind, ValidationResult> {
    if nsec3.contains_type(qtype) || nsec3.contains_type(5) {
        return Err(bogus(ValidationReason::ConflictingProof));
    }
    classify_absence(qtype, nsec3.contains_type(2), nsec3.contains_type(6))
}

fn classify_absence(
    qtype: u16,
    has_ns: bool,
    has_soa: bool,
) -> Result<NodataKind, ValidationResult> {
    if qtype == 43 {
        // DS absent at a delegation (NS present, SOA absent) proves the path
        // is unsigned; anything else is not a delegation-level DS NODATA.
        if !has_ns || has_soa {
            return Err(indeterminate(ValidationReason::InvalidEvidence));
        }
        return Ok(NodataKind::NoDs);
    }
    if has_ns && !has_soa {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    Ok(NodataKind::Absent)
}

/// Validates an NXDOMAIN proof realised by plain NSEC or by NSEC3.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_nxdomain(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    proofs: &NegativeProof<'_>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl Nsec3Hasher + ?Sized),
    budget: &mut Budget,
) -> ProofResult {
    if !response.answers.is_empty() {
        return Err(indeterminate(ValidationReason::InvalidResponse));
    }
    let zone = final_zone(evidence);
    let closest = closest_encloser(proofs, zone)?;
    let next_name = next_closer(&question.name, &closest)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let wildcard_name =
        wildcard_below(&closest).ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let authenticated = authenticate(proofs, evidence, config, digests, verifier, budget)?;
    let proof_ttls = match (proofs, authenticated.as_slice()) {
        (NegativeProof::NsecNxdomain(NsecNxdomain::Apex { .. }), [next, wildcard]) => {
            nsec_covers(next, &next_name)?;
            nsec_covers(wildcard, &wildcard_name)?;
            collect_ttls([next.ttl, wildcard.ttl])?
        }
        (
            NegativeProof::NsecNxdomain(NsecNxdomain::Encloser { .. }),
            [encloser, next, wildcard],
        ) => {
            // The closest-encloser NSEC must exist at the encloser name. No
            // NS/SOA bitmap constraint applies to a plain-name encloser, so a
            // valid proof is not rejected for lacking NS.
            if encloser.owner != &closest {
                return Err(indeterminate(ValidationReason::InvalidEvidence));
            }
            nsec_covers(next, &next_name)?;
            nsec_covers(wildcard, &wildcard_name)?;
            collect_ttls([encloser.ttl, next.ttl, wildcard.ttl])?
        }
        (NegativeProof::Nsec3Nxdomain { .. }, [encloser, next, wildcard]) => {
            nsec3_nxdomain(
                encloser,
                next,
                wildcard,
                &closest,
                &next_name,
                &wildcard_name,
                hasher,
                config,
            )?;
            collect_ttls([encloser.ttl, next.ttl, wildcard.ttl])?
        }
        _ => return Err(incomplete()),
    };
    negative_ttl(response, evidence, config, verifier, budget, &proof_ttls)
}

/// Closest encloser for an NXDOMAIN proof, validated against the final zone.
fn closest_encloser(proofs: &NegativeProof<'_>, zone: &Name) -> Result<Name, ValidationResult> {
    let closest = match proofs {
        NegativeProof::NsecNxdomain(NsecNxdomain::Apex { .. }) => zone.clone(),
        NegativeProof::NsecNxdomain(NsecNxdomain::Encloser {
            closest_encloser, ..
        }) => closest_encloser.rrset[0].name.clone(),
        NegativeProof::Nsec3Nxdomain {
            closest_encloser, ..
        } => (*closest_encloser).clone(),
        _ => return Err(indeterminate(ValidationReason::InvalidResponse)),
    };
    if !closest.ends_with(zone) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    Ok(closest)
}

/// Requires `proof` to be an authenticated NSEC interval strictly covering
/// `name`, with a next name not below `name` (not an empty nonterminal).
fn nsec_covers(proof: &Proof<'_>, name: &Name) -> Result<(), ValidationResult> {
    let ProofValue::Nsec(nsec) = &proof.value else {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    };
    if !nsec.covers_name(proof.owner, name) || nsec.next_name().ends_with(name) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    Ok(())
}

fn collect_ttls<const N: usize>(ttls: [Option<u32>; N]) -> Result<Vec<u32>, ValidationResult> {
    ttls.into_iter()
        .map(|ttl| ttl.ok_or_else(incomplete))
        .collect()
}

/// Validates an authenticated NSEC3 opt-out delegation.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_opt_out(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    proofs: &NegativeProof<'_>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl Nsec3Hasher + ?Sized),
    budget: &mut Budget,
) -> ProofResult {
    if !response.answers.is_empty() {
        return Err(indeterminate(ValidationReason::InvalidResponse));
    }
    let NegativeProof::Nsec3OptOut {
        delegation,
        closest_encloser,
        ..
    } = proofs
    else {
        return Err(indeterminate(ValidationReason::InvalidResponse));
    };
    let zone = final_zone(evidence);
    if !delegation.ends_with(closest_encloser)
        || delegation.label_count() <= closest_encloser.label_count()
        || !closest_encloser.ends_with(zone)
        || !question.name.ends_with(delegation)
    {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    let authenticated = authenticate(proofs, evidence, config, digests, verifier, budget)?;
    let [encloser, next] = authenticated.as_slice() else {
        return Err(incomplete());
    };
    let (ProofValue::Nsec3(e), ProofValue::Nsec3(n)) = (&encloser.value, &next.value) else {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    };
    if !n.opt_out() || !nsec3_same_parameters(e, n) || !nsec3_closest_encloser_ok(e) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    let encloser_owner = e
        .owner_hash(encloser.owner, encloser.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let next_owner = n
        .owner_hash(next.owner, next.zone)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let closest_hash = nsec3_digest(e, closest_encloser, hasher, config)?;
    let next_name = next_closer(delegation, closest_encloser)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let next_hash = nsec3_digest(n, &next_name, hasher, config)?;
    if closest_hash != encloser_owner || n.covers_hash(&next_owner, &next_hash) != Some(true) {
        return Err(indeterminate(ValidationReason::InvalidEvidence));
    }
    let marginal = negative_ttl(
        response,
        evidence,
        config,
        verifier,
        budget,
        &collect_ttls([encloser.ttl, next.ttl])?,
    )?;
    Ok(marginal)
}

/// Closest encloser and true next-closer for a wildcard-expanded answer.
///
/// Per RFC 4034 §3.1.3 and RFC 4035 Appendix B.6 the source of synthesis is
/// the rightmost `RRSIG.labels` labels of the expanded owner prefixed with
/// `*`, and its parent is that same suffix without `*`:
/// `suffix(owner, owner_labels - labels)`. The next-closer name that must be
/// proven not to exist is one label *closer to the QNAME* than that parent:
/// `suffix(owner, owner_labels - labels - 1)`. For a labels-2 owner like
/// `a.z.w.example` this is `z.w.example`, not the owner's parent; for a
/// labels-1 owner like `a.b.example` it is `b.example`, so an existing closer
/// encloser can never be denied and the answer cannot be Secure.
fn wildcard_enclosers(owner: &Name, labels: u8) -> Option<(Name, Name)> {
    let owner_labels = owner.label_count();
    let labels = usize::from(labels);
    // A wildcard expansion needs strictly fewer labels than the owner.
    if labels == 0 || labels >= owner_labels {
        return None;
    }
    let wildcard_parent = suffix(owner, owner_labels - labels);
    let next_closer = suffix(owner, owner_labels - labels - 1);
    // The next closer is strictly below the parent and one label longer.
    if next_closer.label_count() != wildcard_parent.label_count() + 1 {
        return None;
    }
    Some((wildcard_parent, next_closer))
}

/// Verifies the closest-match denial required for a wildcard-expanded answer
/// (RFC 4035 §5.3.4, RFC 4034 §3.1.3, RFC 5155 §8.8).
///
/// `owner` is the expanded answer name and `labels` the RRSIG label count.
/// The proof must show that the true next-closer name does not exist:
///
/// * NSEC: an NSEC covering the next-closer name (the QNAME itself for a
///   labels-1 expansion). It deliberately does **not** ask for an NSEC
///   covering the wildcard source record — that owner exists whenever the
///   signature is genuine, so no interval can cover it.
/// * NSEC3 (RFC 5155 §8.8): an NSEC3 matching the closest encloser (the
///   wildcard parent) and an NSEC3 covering the next-closer hash.
#[allow(clippy::too_many_arguments)]
pub(super) fn wildcard_closer(
    _response: &Message,
    evidence: &ValidationEvidence<'_>,
    proofs: &NegativeProof<'_>,
    owner: &Name,
    labels: u8,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl Nsec3Hasher + ?Sized),
    budget: &mut Budget,
) -> Result<u32, ValidationResult> {
    let (wildcard_parent, next_closer_name) = wildcard_enclosers(owner, labels)
        .ok_or_else(|| indeterminate(ValidationReason::InvalidEvidence))?;
    let zone = final_zone(evidence);
    if !wildcard_parent.ends_with(zone) || !next_closer_name.ends_with(zone) {
        return Err(bogus(ValidationReason::WrongSignerHint));
    }
    // Authenticate only the proofs the closer-match needs: for NSEC just the
    // next-closer denial; for NSEC3 the encloser match and next-closer
    // coverage. The trailing `wildcard` slot is not used for a wildcard
    // expansion and is deliberately not required nor authenticated.
    let proof_ttls = match proofs {
        NegativeProof::NsecNxdomain(NsecNxdomain::Apex { next_closer, .. })
        | NegativeProof::NsecNxdomain(NsecNxdomain::Encloser { next_closer, .. }) => {
            let authenticated =
                authenticate_list(&[next_closer], evidence, config, digests, verifier, budget)?;
            let [next] = authenticated.as_slice() else {
                return Err(incomplete());
            };
            nsec_covers(next, &next_closer_name)?;
            collect_ttls([next.ttl])?
        }
        NegativeProof::Nsec3Nxdomain {
            encloser,
            next_closer,
            ..
        } => {
            let authenticated = authenticate_list(
                &[encloser, next_closer],
                evidence,
                config,
                digests,
                verifier,
                budget,
            )?;
            let [encloser, next] = authenticated.as_slice() else {
                return Err(incomplete());
            };
            nsec3_wildcard(
                encloser,
                next,
                &wildcard_parent,
                &next_closer_name,
                hasher,
                config,
            )?;
            collect_ttls([encloser.ttl, next.ttl])?
        }
        _ => return Err(incomplete()),
    };
    proof_ttls
        .into_iter()
        .min()
        .ok_or_else(|| indeterminate(ValidationReason::IncompleteEvidence))
}
