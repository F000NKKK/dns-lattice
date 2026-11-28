//! Strict NSEC3 NODATA response verification.

use crate::dnssec::{
    Dnskey, Rrsig,
    cache::{DelegationSignatureTtls, authenticated_chain_ttl, authenticated_negative_ttl},
    crypto::{DsDigest, SignatureVerifier},
    delegation::{DelegationProof, PositiveAnswerProof},
    nsec3::{hash::Nsec3Hasher, proof::Nsec3NodataProof},
};
use crate::{Class, Message, Name, Opcode, Question, RData, Rcode, RecordType, ResourceRecord};

/// Material for a strict direct NSEC3 NODATA response.
///
/// Both RRsets and their RRSIGs must appear in the authority section. The
/// caller supplies the trusted anchor and a verified zone-cut path; no
/// lookup, alias handling or complete DNSSEC response validation is done.
pub struct Nsec3NodataResponseProof<'a> {
    /// Positive delegations from the anchor to the signing zone.
    pub chain: &'a [DelegationProof<'a>],
    /// Received signature TTLs for every delegation.
    pub chain_signature_ttls: &'a [DelegationSignatureTtls],
    /// One NSEC3 RR at the hash of the question name.
    pub nsec3_rrset: &'a [ResourceRecord],
    /// RRSIG covering that NSEC3 RRset.
    pub nsec3_signature: &'a Rrsig<'a>,
    /// One SOA RR at the signing zone apex.
    pub soa_rrset: &'a [ResourceRecord],
    /// RRSIG covering the SOA RRset.
    pub soa_signature: &'a Rrsig<'a>,
}

/// Why a strict NSEC3 NODATA response check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nsec3NodataResponseError {
    /// Unsupported response shape, missing evidence, or invalid lifetimes.
    InvalidResponse,
    /// NSEC3 denial, signature, trust chain or hashing did not verify.
    InvalidDenial,
    /// The SOA RRset or its signature did not verify.
    InvalidSoa,
}
impl std::fmt::Display for Nsec3NodataResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NSEC3 NODATA response failed: {self:?}")
    }
}
impl std::error::Error for Nsec3NodataResponseError {}

/// Finds the shortest TTL among exact matching RRSIGs in the response.
fn signature_ttl(
    records: &[ResourceRecord],
    owner: &Name,
    class: Class,
    signature: &Rrsig<'_>,
) -> Option<u32> {
    records
        .iter()
        .filter(|rr| rr.name == *owner && rr.class == class && rr.rtype.to_u16() == 46)
        .filter_map(|rr| match &rr.rdata {
            RData::Unknown { rtype: 46, data }
                if Rrsig::parse(data).as_ref() == Some(signature) =>
            {
                Some(rr.ttl)
            }
            _ => None,
        })
        .min()
}

/// Checks the single supplied RR is the entire matching authority RRset.
fn present_singleton(records: &[ResourceRecord], supplied: &[ResourceRecord]) -> bool {
    let [expected] = supplied else { return false };
    let mut matches = records.iter().filter(|rr| {
        rr.name == expected.name && rr.class == expected.class && rr.rtype == expected.rtype
    });
    matches.next() == Some(expected) && matches.next().is_none()
}

impl Nsec3NodataResponseProof<'_> {
    /// Verifies the direct negative response and returns its cache TTL in seconds.
    ///
    /// A zero TTL must not be cached. The caller remains responsible for
    /// trust-anchor lifetime, zone cuts, local policy and any other records it
    /// relies on. Unchecked authority/additional data is not authenticated.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        response: &Message,
        question: &Question,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        hasher: &(impl Nsec3Hasher + ?Sized),
        max_iterations: u16,
        now: u32,
    ) -> Result<u32, Nsec3NodataResponseError> {
        use Nsec3NodataResponseError as E;
        if !response.header.qr
            || response.header.truncated
            || response.header.opcode != Opcode::Query
            || response.header.rcode != Rcode::NoError
            || response.questions.as_slice() != [question.clone()]
            || !response.answers.is_empty()
            || question.qclass != anchor_class
            || !present_singleton(&response.authorities, self.nsec3_rrset)
            || !present_singleton(&response.authorities, self.soa_rrset)
        {
            return Err(E::InvalidResponse);
        }
        let [nsec] = self.nsec3_rrset else {
            return Err(E::InvalidResponse);
        };
        let [soa] = self.soa_rrset else {
            return Err(E::InvalidResponse);
        };
        let zone = self
            .chain
            .last()
            .map_or(anchor_zone, |step| step.child_zone);
        if soa.name != *zone
            || soa.rtype != RecordType::Soa
            || soa.class != anchor_class
            || !matches!(soa.rdata, RData::Soa { .. })
        {
            return Err(E::InvalidResponse);
        }
        let nsec_sig_ttl = signature_ttl(
            &response.authorities,
            &nsec.name,
            anchor_class,
            self.nsec3_signature,
        )
        .ok_or(E::InvalidResponse)?;
        let soa_sig_ttl = signature_ttl(
            &response.authorities,
            &soa.name,
            anchor_class,
            self.soa_signature,
        )
        .ok_or(E::InvalidResponse)?;
        Nsec3NodataProof {
            chain: self.chain,
            query_name: &question.name,
            query_type: question.qtype,
            rrset: self.nsec3_rrset,
            signature: self.nsec3_signature,
        }
        .verify(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            hasher,
            max_iterations,
            now,
        )
        .map_err(|_| E::InvalidDenial)?;
        PositiveAnswerProof {
            chain: self.chain,
            query_name: zone,
            query_type: RecordType::Soa,
            rrset: self.soa_rrset,
            signature: self.soa_signature,
        }
        .verify(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )
        .map_err(|_| E::InvalidSoa)?;
        let nsec_ttl = self
            .nsec3_signature
            .authenticated_ttl(now, nsec_sig_ttl, &[nsec.ttl])
            .ok_or(E::InvalidResponse)?;
        let soa_ttl = self
            .soa_signature
            .authenticated_ttl(now, soa_sig_ttl, &[soa.ttl])
            .ok_or(E::InvalidResponse)?;
        let chain_ttl = authenticated_chain_ttl(self.chain, self.chain_signature_ttls, now)
            .map_err(|_| E::InvalidResponse)?
            .unwrap_or(u32::MAX);
        authenticated_negative_ttl(soa, soa_ttl, &[nsec_ttl, chain_ttl]).ok_or(E::InvalidResponse)
    }
}

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;
