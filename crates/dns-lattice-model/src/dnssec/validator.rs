//! Complete offline DNSSEC validation over supplied evidence.
//!
//! This module classifies a response that has already been received from the
//! selected upstream, together with the DS/DNSKEY chain and NSEC or NSEC3
//! denial proofs the caller supplies. It performs no network I/O, record
//! discovery, resolver flag handling or cache insertion; those integrations
//! are separate. Unsigned or unbound evidence is never reported as
//! [`ValidationState::Secure`](crate::dnssec::validator::ValidationState::Secure).
//!
//! # Outcome mapping
//!
//! [`ValidationState`](crate::dnssec::validator::ValidationState) is non-exhaustive;
//! [`ValidationReason`](crate::dnssec::validator::ValidationReason) is a coarse,
//! deterministic reason intended for diagnostics and policy. The precise
//! helper error is retained privately and is not part of the public contract.
//!
//! | Situation | State | Reason |
//! | --- | --- | --- |
//! | Supported signed answer (incl. wildcard with closer proof), NSEC/NSEC3 NXDOMAIN or NODATA, every chain step verified | `Secure` | `Secure` |
//! | `CD=1` supplied (caller bypass; no proof produced) | `Indeterminate` | `CheckingDisabled` |
//! | Authenticated absence of DS, or valid NSEC3 opt-out delegation | `Insecure` | `NoDsProof`/`OptOutDelegation` |
//! | Authenticated but cryptographically invalid signature, broken chain, or contradictory proof | `Bogus` | specific |
//! | Unsupported algorithm/digest, incomplete or inconsistent evidence, exceeded budget | `Indeterminate` | specific |
//! | Question type this validator does not authenticate (ANY, AXFR, ...) | `Indeterminate` | `UnsupportedQuery` |
//!
//! # Fixed caps and per-validation budgets
//!
//! Structural caps are fixed: at most 8 RRSIGs per RRset, at most 2 matching
//! DNSKEY key-tag candidates/collisions, at most 32 zones in a supplied chain
//! and at most 64 aliases in one answer. The per-validation budgets are
//! configurable on [`DnssecConfig`](crate::dnssec::config::DnssecConfig): the
//! DNSSEC record count (default 512), canonical DNSSEC bytes (default
//! 1 MiB) and work units for signature verifications, key-candidate trials
//! and NSEC3 digest invocations (default 4096). They bound one validation and
//! never cap cache or network capacity. Exceeding any budget yields
//! `Indeterminate` before the expensive step, never `Insecure`.
//!
//! # NSEC3 iteration limit
//!
//! The effective NSEC3 iteration limit defaults to 100 and is
//! operator-configurable up to the 16-bit wire maximum through
//! [`DnssecConfig::with_nsec3_iterations`](crate::dnssec::config::DnssecConfig::with_nsec3_iterations);
//! there is no fixed application ceiling. Supplied NSEC3 records are scanned
//! before any hashing; a record above the effective limit makes the result
//! `Indeterminate`.
//!
//! # Supported proof set
//!
//! Positive RRsets, CNAME chains and DNAME synthesis; a wildcard-expanded
//! answer additionally requires the RFC 4035 §5.3.4 closer-match denial
//! through the `proofs` argument — for NSEC a covering of the true
//! next-closer name, and for NSEC3 the RFC 5155 §8.8 closest-encloser match
//! plus next-closer coverage. NSEC3 closest enclosers obey the §8.3 NS/SOA
//! bitmap rule, so a parent-side delegation cannot authenticate names inside
//! a signed child. Signed NSEC NXDOMAIN (explicit
//! apex/encloser set), NSEC and NSEC3 NXDOMAIN/NODATA, authenticated DS
//! absence (`Insecure`) and NSEC3 opt-out are supported. The supplied
//! DS/DNSKEY chain is verified step by step, and the strongest supported DS
//! digest is chosen per RFC 4509 regardless of record order. Authenticated TTLs are computed from the RRset, its RRSIG, the
//! chain and, for negative answers, the SOA and proof bounds.
//!
//! # Discovery boundary
//!
//! The caller must supply every record the classification depends on, all
//! measured at the same instant, and the DS/DNSKEY chain already tied to the
//! configured trust anchors. Fetching missing DS/DNSKEY or denial material
//! through the selected upstream group is a later integration; this validator
//! only consumes what it is given and reports `Indeterminate` when evidence is
//! incomplete.

mod answer;
mod budget;
mod chain;
mod denial;
mod denial_nsec3;
mod limits;
mod positive;

#[cfg(test)]
mod tests;

use crate::dnssec::anchors::AnchorError;
pub use crate::dnssec::anchors::TrustAnchorSet;
use crate::dnssec::config::DnssecConfig;
use crate::dnssec::crypto::{DsDigest, SignatureVerifier};
use crate::dnssec::delegation::DelegationProof;
use crate::dnssec::nsec3::hash::Nsec3Hasher;
use crate::dnssec::{Dnskey, Rrsig};
use crate::{Class, Message, Name, Opcode, Question, RData, Rcode, ResourceRecord};

use self::budget::Budget;

pub use self::limits::MAX_ALIASES;
pub use self::limits::MAX_CHAIN_ZONES;
pub use self::limits::MAX_KEY_CANDIDATES;
pub use self::limits::MAX_RRSIGS_PER_RRSET;

/// The result of validating one response.
///
/// Only [`ValidationState::Secure`] may ever set the response AD bit, and only
/// when the original client query also asked for it; that gating is resolver
/// policy, not part of this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationState {
    /// Every required chain step, answer RRset and denial proof verified.
    Secure,
    /// Authenticated proof that no signature is required on this path.
    Insecure,
    /// Authenticated data is cryptographically invalid, a chain is broken or
    /// supplied proofs contradict each other.
    Bogus,
    /// Evidence is missing, unsupported or inconsistent, or a budget was
    /// exceeded; no conclusion could be reached.
    Indeterminate,
}

impl ValidationState {
    /// True only for [`ValidationState::Secure`].
    pub const fn is_secure(self) -> bool {
        matches!(self, Self::Secure)
    }
}

/// A coarse, deterministic reason for a [`ValidationState`].
///
/// The reason never carries raw cryptographic detail. A given input always
/// maps to the same reason; the first failing check in validation order
/// determines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationReason {
    /// Secure: all chains, answers and proofs verified.
    Secure,
    /// The caller marked the query as checking disabled; no proof was made.
    CheckingDisabled,
    /// Authenticated absence of a DS record at a delegation.
    NoDsProof,
    /// Authenticated NSEC3 opt-out delegation.
    OptOutDelegation,
    /// A signed RRset or DS RRset failed signature verification.
    InvalidSignature,
    /// A supplied positive chain did not verify or did not join the anchors.
    BrokenChain,
    /// Signed denial records contradict each other or the response.
    ConflictingProof,
    /// A supplied record or its required associated records are malformed.
    InvalidEvidence,
    /// A signature covers data with an unsupported algorithm family.
    UnsupportedAlgorithm,
    /// A DS digest type is not supported.
    UnsupportedDigest,
    /// The question type or record type cannot be authenticated here.
    UnsupportedQuery,
    /// A supplied NSEC3 record exceeds the effective iteration limit.
    Nsec3IterationsExceeded,
    /// A per-validation record, byte or work budget was exceeded.
    BudgetExceeded,
    /// Required evidence (chain steps, proofs, signatures) was not supplied.
    IncompleteEvidence,
    /// The response header, question, sections or TTL metadata were rejected.
    InvalidResponse,
    /// The answer contains more aliases than the fixed alias cap.
    AliasLimitExceeded,
    /// A signature names a zone the supplied evidence does not authenticate.
    WrongSignerHint,
}

/// The full outcome of one validation, including an authenticated lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidationResult {
    /// The overall state.
    pub state: ValidationState,
    /// A coarse diagnostic reason consistent with `state`.
    pub reason: ValidationReason,
    /// Authenticated lifetime in seconds for a Secure or authenticated
    /// Insecure result; `None` for Bogus and Indeterminate. A returned zero
    /// must not be cached.
    pub authenticated_ttl: Option<u32>,
}

impl ValidationResult {
    const fn new(state: ValidationState, reason: ValidationReason) -> Self {
        Self {
            state,
            reason,
            authenticated_ttl: None,
        }
    }

    fn bounded(state: ValidationState, reason: ValidationReason, ttl: u32) -> Self {
        Self {
            state,
            reason,
            authenticated_ttl: Some(ttl),
        }
    }
}

/// One signed NSEC or NSEC3 record set, signed by the zone its `chain`
/// authenticates.
///
/// The caller provides the record(s), the signature(s) covering them and the
/// same positive delegation path used for answer RRsets. Records are untrusted
/// input; the validator authenticates them from the configured anchors.
#[derive(Clone, Copy)]
pub struct SignedProof<'a> {
    /// Positive delegations from the anchor to the signing zone.
    pub chain: &'a [DelegationProof<'a>],
    /// The NSEC (type 47) or NSEC3 (type 50) RRset; one record per proof.
    pub rrset: &'a [ResourceRecord],
    /// Signatures covering `rrset`.
    pub signatures: &'a [ResourceRecord],
}

/// NSEC evidence for an NXDOMAIN response at an explicit proof set.
///
/// Either [`Apex`](Self::Apex) (closest encloser is the authenticated zone
/// apex) or [`Encloser`](Self::Encloser) (the closest encloser is proven by
/// its own NSEC) may be supplied. The caller identifies the closest encloser;
/// the validator checks the next-closer and wildcard denials itself.
#[derive(Clone, Copy)]
pub enum NsecNxdomain<'a> {
    /// Closest encloser is the signing zone apex.
    Apex {
        /// NSEC whose interval covers the next-closer name.
        next_closer: SignedProof<'a>,
        /// NSEC whose interval covers the apex wildcard.
        wildcard: SignedProof<'a>,
    },
    /// Closest encloser exists and is proven by its own NSEC.
    Encloser {
        /// Exact-owner NSEC proving the closest encloser exists.
        closest_encloser: SignedProof<'a>,
        /// NSEC whose interval covers the next-closer name.
        next_closer: SignedProof<'a>,
        /// NSEC whose interval covers the wildcard below the encloser.
        wildcard: SignedProof<'a>,
    },
}

/// NSEC evidence for a NODATA response at the exact queried name.
#[derive(Clone, Copy)]
pub struct NsecNodata<'a> {
    /// NSEC owned by the queried name whose bitmap lacks the queried type.
    pub nsec: SignedProof<'a>,
}

/// One signed NSEC3 RRset for the NXDOMAIN, NODATA or opt-out cases.
pub type Nsec3Proof<'a> = SignedProof<'a>;

/// Denial-of-existence evidence for a negative response.
#[derive(Clone, Copy)]
pub enum NegativeProof<'a> {
    /// Signed NSEC proof of NXDOMAIN.
    NsecNxdomain(NsecNxdomain<'a>),
    /// Signed NSEC proof of NODATA at the queried name.
    NsecNodata(NsecNodata<'a>),
    /// Signed NSEC3 proof of NXDOMAIN with an explicit closest encloser.
    Nsec3Nxdomain {
        /// Closest existing ancestor as determined by the caller.
        closest_encloser: &'a Name,
        /// Signed NSEC3 matching the closest-encloser hash.
        encloser: Nsec3Proof<'a>,
        /// Signed NSEC3 covering the next-closer hash.
        next_closer: Nsec3Proof<'a>,
        /// Signed NSEC3 covering the wildcard hash.
        wildcard: Nsec3Proof<'a>,
    },
    /// Signed NSEC3 NODATA at the exact queried name.
    Nsec3Nodata {
        /// Signed NSEC3 whose owner hash matches the queried name.
        proof: Nsec3Proof<'a>,
    },
    /// Signed NSEC3 opt-out evidence for a delegation the caller established.
    Nsec3OptOut {
        /// Delegated child name.
        delegation: &'a Name,
        /// Closest provable existing ancestor of the delegation.
        closest_encloser: &'a Name,
        /// Signed NSEC3 matching the closest-encloser hash.
        encloser: Nsec3Proof<'a>,
        /// Signed NSEC3 with opt-out covering the next-closer name.
        next_closer: Nsec3Proof<'a>,
    },
}

/// All evidence for one response.
///
/// `chain` is shared by the answer RRsets and the denial proofs: the records
/// in one response come from one zone (or one alias path), so the answer and
/// its proofs use the same supplied delegation path. If a proof needs a
/// different signing zone, `validate_response` reports `Indeterminate`.
#[derive(Clone, Copy)]
pub struct ValidationEvidence<'a> {
    /// Positive delegations from the configured anchor to the signing zone.
    /// Empty means the anchor key itself signs the data.
    pub chain: &'a [DelegationProof<'a>],
    /// Trusted parent-zone key for the first step (or the anchor key).
    pub anchor_key: &'a Dnskey<'a>,
    /// Trusted anchor zone.
    pub anchor_zone: &'a Name,
    /// DNS class required for all evidence.
    pub anchor_class: Class,
    /// Received RRSIG TTLs for every `chain` step, measured at `now`.
    ///
    /// Must be empty exactly when `chain` is empty; otherwise its length must
    /// equal `chain`. Used to bound both positive and negative authenticated
    /// TTLs by each ancestor DS/DNSKEY signature window.
    pub chain_signature_ttls: &'a [crate::dnssec::cache::DelegationSignatureTtls],
    /// Unix time modulo 2^32, shared by every time-dependent check.
    pub now: u32,
}

/// Validates a supplied response offline and classifies it.
///
/// `cd_requested` records whether the original client query set CD; a true
/// value makes this function return `Indeterminate`/`CheckingDisabled`
/// because local validation is intentionally bypassed. The response header,
/// question and sections are checked against `question`; authority and
/// additional data are only used through the explicit `proofs` argument.
/// Every backend must be trusted code. No I/O, clock access or response
/// mutation happens here.
#[allow(clippy::too_many_arguments)]
pub fn validate_response(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    proofs: Option<&NegativeProof<'_>>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl Nsec3Hasher + ?Sized),
    cd_requested: bool,
) -> ValidationResult {
    let mut budget = Budget::new(config);
    if evidence.chain_signature_ttls.len() != evidence.chain.len() {
        return ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::IncompleteEvidence,
        );
    }
    classify(
        response,
        question,
        evidence,
        proofs,
        config,
        digests,
        verifier,
        hasher,
        cd_requested,
        &mut budget,
    )
}

/// Validates an anchored DNSKEY RRset directly against the configured trust
/// anchors, returning its authenticated lifetime.
///
/// Use this to start a supplied chain: after the caller authenticates an
/// anchored DNSKEY RRset and builds the first `DelegationProof` whose parent
/// key is one of those DNSKEYs, the same authenticated keys can be handed to
/// [`ValidationEvidence::anchor_key`]. `root` must be the anchor owner and the
/// RRSIG signer, `rrset` must be the DNSKEY RRset at `root`, and `signatures`
/// must cover it. Only digests present in `digests` are tried. No chain,
/// answer or proof is validated here.
#[allow(clippy::too_many_arguments)]
pub fn verify_anchored_rrset(
    anchors: &TrustAnchorSet,
    verifier: &(impl SignatureVerifier + ?Sized),
    root: &Name,
    rrset: &[ResourceRecord],
    signatures: &[ResourceRecord],
    digests: &[&dyn DsDigest],
    config: &DnssecConfig,
    now: u32,
) -> ValidationResult {
    let mut budget = Budget::new(config);
    if rrset.is_empty()
        || !rrset
            .iter()
            .all(|rr| rr.name == *root && rr.rtype.to_u16() == 48)
    {
        return ValidationResult::new(ValidationState::Bogus, ValidationReason::InvalidEvidence);
    }
    if budget
        .charge_records(rrset.len() + signatures.len())
        .is_err()
    {
        return ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::BudgetExceeded,
        );
    }
    anchored_lifetime(
        anchors,
        verifier,
        root,
        rrset,
        signatures,
        digests,
        now,
        &mut budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn anchored_lifetime(
    anchors: &TrustAnchorSet,
    verifier: &(impl SignatureVerifier + ?Sized),
    root: &Name,
    rrset: &[ResourceRecord],
    signatures: &[ResourceRecord],
    digests: &[&dyn DsDigest],
    now: u32,
    budget: &mut Budget,
) -> ValidationResult {
    let mut parsed = Vec::new();
    for record in signatures {
        if record.name != *root || record.rtype.to_u16() != 46 {
            continue;
        }
        if let RData::Unknown { rtype: 46, data } = &record.rdata
            && let Some(signature) = Rrsig::parse(data)
        {
            parsed.push((signature, record.ttl));
        }
    }
    let ttls: Vec<u32> = rrset.iter().map(|rr| rr.ttl).collect();
    let mut crypto_failure = false;
    for (signature, signature_ttl) in &parsed {
        if signature.type_covered != 48 || signature.signer != *root {
            continue;
        }
        for digest in digests {
            if budget.charge_work(1).is_err() {
                return ValidationResult::new(
                    ValidationState::Indeterminate,
                    ValidationReason::BudgetExceeded,
                );
            }
            match anchors.authenticate_dnskey_rrset(*digest, verifier, root, rrset, signature, now)
            {
                Ok(()) => match signature.authenticated_ttl(now, *signature_ttl, &ttls) {
                    Some(ttl) => {
                        return ValidationResult::bounded(
                            ValidationState::Secure,
                            ValidationReason::Secure,
                            ttl,
                        );
                    }
                    None => {
                        return ValidationResult::new(
                            ValidationState::Indeterminate,
                            ValidationReason::InvalidEvidence,
                        );
                    }
                },
                Err(AnchorError::NoMatchingAnchor)
                | Err(AnchorError::Signature(_))
                | Err(AnchorError::EmptyDnskeyRrset) => crypto_failure = true,
                Err(AnchorError::UnsupportedAlgorithm) => {
                    return ValidationResult::new(
                        ValidationState::Indeterminate,
                        ValidationReason::UnsupportedAlgorithm,
                    );
                }
                Err(AnchorError::EmptySet) => {
                    return ValidationResult::new(
                        ValidationState::Indeterminate,
                        ValidationReason::IncompleteEvidence,
                    );
                }
                Err(
                    AnchorError::InvalidDnskey
                    | AnchorError::InvalidProtocol
                    | AnchorError::NotZoneKey,
                ) => {
                    return ValidationResult::new(
                        ValidationState::Indeterminate,
                        ValidationReason::InvalidEvidence,
                    );
                }
            }
        }
    }
    if crypto_failure {
        ValidationResult::new(ValidationState::Bogus, ValidationReason::InvalidSignature)
    } else {
        ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::IncompleteEvidence,
        )
    }
}

/// Ordering of the response checks and the overall classification.
#[allow(clippy::too_many_arguments)]
fn classify(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    proofs: Option<&NegativeProof<'_>>,
    config: &DnssecConfig,
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    hasher: &(impl Nsec3Hasher + ?Sized),
    cd_requested: bool,
    budget: &mut Budget,
) -> ValidationResult {
    if response.header.checking_disabled || cd_requested {
        return ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::CheckingDisabled,
        );
    }
    if let Err(error) = denial::preflight_parameters(proofs, config) {
        return error;
    }
    if let Err(error) = denial::scan_proofs(proofs, config, budget) {
        return error;
    }
    if !response.header.qr
        || response.header.truncated
        || response.header.opcode != Opcode::Query
        || response.questions.as_slice() != [question.clone()]
        || question.qclass != evidence.anchor_class
        || unsupported_query(question.qtype.to_u16())
    {
        return ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::InvalidResponse,
        );
    }
    if let Err(error) = chain::verify_chain(evidence, config, digests, verifier, budget) {
        return error;
    }
    let chain_ttl =
        match chain::chain_lifetime(evidence.chain, evidence.chain_signature_ttls, evidence.now) {
            Ok(ttl) => ttl.unwrap_or(u32::MAX),
            Err(error) => return error,
        };
    let bounded = |ttl: u32| ttl.min(chain_ttl);
    match response.header.rcode {
        Rcode::NoError if !response.answers.is_empty() => match answer::validate_positive(
            response, question, evidence, proofs, config, digests, verifier, hasher, budget,
        ) {
            Ok(ttl) => ValidationResult::bounded(
                ValidationState::Secure,
                ValidationReason::Secure,
                bounded(ttl),
            ),
            Err(error) => error,
        },
        Rcode::NoError => match proofs {
            Some(proofs) => match denial::validate_nodata(
                response, question, evidence, proofs, config, digests, verifier, hasher, budget,
            ) {
                Ok((state, ttl)) => ValidationResult::bounded(
                    state,
                    match state {
                        ValidationState::Insecure => ValidationReason::NoDsProof,
                        _ => ValidationReason::Secure,
                    },
                    bounded(ttl),
                ),
                Err(result) => result,
            },
            None => ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::IncompleteEvidence,
            ),
        },
        Rcode::NxDomain if matches!(proofs, Some(NegativeProof::Nsec3OptOut { .. })) => {
            match proofs {
                Some(proofs) => match denial::validate_opt_out(
                    response, question, evidence, proofs, config, digests, verifier, hasher, budget,
                ) {
                    Ok(ttl) => ValidationResult::bounded(
                        ValidationState::Insecure,
                        ValidationReason::OptOutDelegation,
                        bounded(ttl),
                    ),
                    Err(result) => result,
                },
                None => unreachable!("guarded by matches!"),
            }
        }
        Rcode::NxDomain => match proofs {
            Some(proofs) => match denial::validate_nxdomain(
                response, question, evidence, proofs, config, digests, verifier, hasher, budget,
            ) {
                Ok(ttl) => ValidationResult::bounded(
                    ValidationState::Secure,
                    ValidationReason::Secure,
                    bounded(ttl),
                ),
                Err(result) => result,
            },
            None => ValidationResult::new(
                ValidationState::Indeterminate,
                ValidationReason::IncompleteEvidence,
            ),
        },
        // Any other RCODE is not an offline-authenticatable answer here.
        _ => ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::InvalidResponse,
        ),
    }
}

/// True for question types this validator cannot authenticate.
fn unsupported_query(qtype: u16) -> bool {
    qtype == 0 || qtype == 41 || qtype == 46 || qtype == 255 || (249..=255).contains(&qtype)
}
