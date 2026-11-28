//! Strict, runtime-independent verification of direct positive responses.

/// Strict NSEC3 NODATA response verification with cache lifetime bounds.
pub mod nsec3_nodata;

use super::{
    Dnskey, Rrsig,
    cache::{ChainTtlError, DelegationSignatureTtls, authenticated_chain_ttl},
    crypto::{DsDigest, SignatureVerifier},
    delegation::{DelegationProof, PositiveAnswerError, PositiveAnswerProof},
};
use crate::{Class, Message, Name, Opcode, Question, RData, Rcode, ResourceRecord};

/// Why a direct positive DNS response could not be verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositiveResponseError {
    /// Header, question, answer shape or signature RDATA is unsupported.
    InvalidResponse,
    /// No usable signature was provided for the answer RRset.
    NoSignature,
    /// All supplied signatures failed authentication.
    Authentication(PositiveAnswerError),
    /// Signature TTL metadata was incomplete or a chain lifetime was invalid.
    ChainTtl(ChainTtlError),
}

/// Verifies a direct positive answer and bounds its TTL by the supplied
/// authenticated DS/DNSKEY chain. The signature TTLs must correspond to the
/// exact proofs and be measured at the same instant as the response TTLs.
/// Trust-anchor lifetime, local cache policy, zone authority, and the
/// authority/additional sections remain the caller's responsibility.
#[allow(clippy::too_many_arguments)]
pub fn verify_direct_positive_with_chain_ttl(
    response: &Message,
    question: &Question,
    anchor_zone: &Name,
    anchor_key: &Dnskey<'_>,
    anchor_class: Class,
    chain: &[DelegationProof<'_>],
    signature_ttls: &[DelegationSignatureTtls],
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    now: u32,
) -> Result<u32, PositiveResponseError> {
    let answer_ttl = verify_direct_positive(
        response,
        question,
        anchor_zone,
        anchor_key,
        anchor_class,
        chain,
        digests,
        verifier,
        now,
    )?;
    let chain_ttl = authenticated_chain_ttl(chain, signature_ttls, now)
        .map_err(PositiveResponseError::ChainTtl)?;
    Ok(chain_ttl.map_or(answer_ttl, |ttl| ttl.min(answer_ttl)))
}
impl std::fmt::Display for PositiveResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC positive response check failed: {self:?}")
    }
}
impl std::error::Error for PositiveResponseError {}

/// Verifies a complete direct positive answer against a caller-supplied chain.
///
/// Only one non-wildcard RRset at the exact question name and its RRSIGs are
/// accepted in the answer section. CNAME/DNAME chains, unrelated records,
/// negative responses and truncated messages are rejected. The caller must
/// establish trust-anchor ownership, zone cuts and final zone authority, and
/// select trusted crypto backends. Authority/additional sections are not
/// authenticated by this function and must not be treated as secure.
///
/// Returns the answer RRset's signature-bound lifetime in seconds. This is
/// not a complete cache lifetime: the caller must additionally bound it by
/// every trust-chain record/signature and applicable local policy. No I/O,
/// clock, response mutation or AD-bit assertion is performed.
#[allow(clippy::too_many_arguments)]
pub fn verify_direct_positive(
    response: &Message,
    question: &Question,
    anchor_zone: &Name,
    anchor_key: &Dnskey<'_>,
    anchor_class: Class,
    chain: &[DelegationProof<'_>],
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    now: u32,
) -> Result<u32, PositiveResponseError> {
    if !response.header.qr
        || response.header.truncated
        || response.header.opcode != Opcode::Query
        || response.header.rcode != Rcode::NoError
        || response.questions.as_slice() != [question.clone()]
        || question.qclass != anchor_class
        || question.qtype.to_u16() == 46
    {
        return Err(PositiveResponseError::InvalidResponse);
    }
    let mut rrset: Vec<ResourceRecord> = Vec::new();
    let mut signatures = Vec::new();
    for record in &response.answers {
        if record.name != question.name || record.class != question.qclass {
            return Err(PositiveResponseError::InvalidResponse);
        }
        if record.rtype.to_u16() == 46 {
            let RData::Unknown { rtype: 46, data } = &record.rdata else {
                return Err(PositiveResponseError::InvalidResponse);
            };
            let signature = Rrsig::parse(data).ok_or(PositiveResponseError::InvalidResponse)?;
            if signature.type_covered != question.qtype.to_u16() {
                return Err(PositiveResponseError::InvalidResponse);
            }
            signatures.push((signature, record.ttl));
        } else if record.rtype == question.qtype {
            rrset.push(record.clone());
        } else {
            return Err(PositiveResponseError::InvalidResponse);
        }
    }
    if rrset.is_empty() {
        return Err(PositiveResponseError::InvalidResponse);
    }
    if signatures.is_empty() {
        return Err(PositiveResponseError::NoSignature);
    }
    let ttls: Vec<_> = rrset.iter().map(|rr| rr.ttl).collect();
    let mut last_error = None;
    for (signature, signature_ttl) in signatures {
        let proof = PositiveAnswerProof {
            chain,
            query_name: &question.name,
            query_type: question.qtype,
            rrset: &rrset,
            signature: &signature,
        };
        match proof.verify(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        ) {
            Ok(()) => {
                return signature
                    .authenticated_ttl(now, signature_ttl, &ttls)
                    .ok_or(PositiveResponseError::InvalidResponse);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(PositiveResponseError::Authentication(
        last_error.expect("nonempty signatures"),
    ))
}

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;
