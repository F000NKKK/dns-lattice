//! Authenticated NSEC proofs of restricted NXDOMAIN cases.

use super::{NodataError, NodataProof};
use crate::dnssec::{
    Dnskey,
    crypto::{DsDigest, SignatureVerifier},
};
use crate::{Class, Name};

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;

/// NSEC evidence for NXDOMAIN when the closest encloser is the zone apex.
///
/// Both NSEC inputs must be owned by the supplied positive chain's final
/// zone and signed by it. They may refer to the same NSEC RRset. The caller
/// remains responsible for authenticating the anchor, verifying every zone
/// cut and the final zone's authority, and interpreting the full response.
pub struct ApexNxdomainProof<'a> {
    /// The name whose nonexistence is checked.
    pub query_name: &'a Name,
    /// Signed NSEC whose open interval covers the next-closer name.
    pub next_closer: NodataProof<'a>,
    /// Signed NSEC whose open interval covers the apex wildcard.
    pub wildcard: NodataProof<'a>,
}

/// Failure to validate the restricted apex-closest-encloser NXDOMAIN case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApexNxdomainError {
    /// The query or NSEC inputs do not describe the supported case.
    InvalidInput,
    /// An NSEC RRset or its supplied chain failed authentication.
    Authentication(NodataError),
    /// An NSEC interval does not cover the name it must deny.
    NotCovered,
    /// A next owner lies below the denied name, which may be an empty nonterminal.
    EmptyNonterminalUnsupported,
}

impl std::fmt::Display for ApexNxdomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC apex NXDOMAIN proof failed: {self:?}")
    }
}
impl std::error::Error for ApexNxdomainError {}

impl ApexNxdomainProof<'_> {
    /// Checks signed NSEC coverage of the next-closer name and apex wildcard.
    ///
    /// This deliberately supports only a zone apex as closest encloser and
    /// rejects potentially existing empty nonterminals. It does not verify
    /// response RCODE, SOA/negative TTL, NSEC3, aliases or zone cuts; the
    /// caller must establish those facts before using the result. Both NSEC
    /// proofs must terminate in the same authenticated zone and DNS class.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<(), ApexNxdomainError> {
        self.verify_with_closest(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_with_closest(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
        closest: Option<&Name>,
    ) -> Result<(), ApexNxdomainError> {
        if self.next_closer.query_type.to_u16() != 47 || self.wildcard.query_type.to_u16() != 47 {
            return Err(ApexNxdomainError::InvalidInput);
        }
        let next = self
            .next_closer
            .authenticate(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(ApexNxdomainError::Authentication)?;
        let wildcard = self
            .wildcard
            .authenticate(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(ApexNxdomainError::Authentication)?;
        let zone = self
            .next_closer
            .chain
            .last()
            .map_or(anchor_zone, |last| last.child_zone);
        let other_zone = self
            .wildcard
            .chain
            .last()
            .map_or(anchor_zone, |last| last.child_zone);
        let closest = closest.unwrap_or(zone);
        if zone != other_zone
            || !closest.ends_with(zone)
            || !self.query_name.ends_with(closest)
            || self.query_name.label_count() <= closest.label_count()
        {
            return Err(ApexNxdomainError::InvalidInput);
        }
        let offset = self.query_name.label_count() - closest.label_count() - 1;
        let next_closer = Name(self.query_name.0[offset..].to_vec());
        let mut wildcard_labels = vec![vec![b'*']];
        wildcard_labels.extend(closest.0.iter().cloned());
        let wildcard_name = Name(wildcard_labels);
        crate::message::encode_name(&wildcard_name, &mut Vec::new())
            .map_err(|_| ApexNxdomainError::InvalidInput)?;
        if !next.covers_name(self.next_closer.query_name, &next_closer)
            || !wildcard.covers_name(self.wildcard.query_name, &wildcard_name)
        {
            return Err(ApexNxdomainError::NotCovered);
        }
        if next.next_name().ends_with(&next_closer)
            || wildcard.next_name().ends_with(&wildcard_name)
        {
            return Err(ApexNxdomainError::EmptyNonterminalUnsupported);
        }
        Ok(())
    }
}

/// NXDOMAIN proof with an explicitly authenticated existing ancestor.
///
/// `closest_encloser` must be an exact-owner signed NSEC. It proves the
/// ancestor exists; the other two NSECs deny its next-closer child and
/// wildcard. All three must be signed by the same authenticated zone.
/// Empty nonterminals as closest enclosers are not supported. The caller
/// must establish zone authority, all zone cuts, alias handling, the response
/// code, and negative-cache lifetime; this is not a complete DNS validator.
pub struct EncloserNxdomainProof<'a> {
    /// The name whose nonexistence is checked.
    pub query_name: &'a Name,
    /// Signed NSEC at the existing ancestor.
    pub closest_encloser: NodataProof<'a>,
    /// Signed interval covering the next-closer name.
    pub next_closer: NodataProof<'a>,
    /// Signed interval covering the ancestor wildcard.
    pub wildcard: NodataProof<'a>,
}

/// Failure to verify an NXDOMAIN proof with an explicit closest encloser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncloserNxdomainError {
    /// The existing ancestor proof is for the wrong type or signing zone.
    InvalidEncloser,
    /// Authentication of the ancestor's NSEC failed.
    Authentication(NodataError),
    /// The name or wildcard denial failed.
    Denial(ApexNxdomainError),
}

impl std::fmt::Display for EncloserNxdomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC NXDOMAIN encloser check failed: {self:?}")
    }
}
impl std::error::Error for EncloserNxdomainError {}

impl EncloserNxdomainProof<'_> {
    /// Authenticates the existing ancestor and checks both denial intervals.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<(), EncloserNxdomainError> {
        if self.closest_encloser.query_type.to_u16() != 47 {
            return Err(EncloserNxdomainError::InvalidEncloser);
        }
        let nsec = self
            .closest_encloser
            .authenticate(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(EncloserNxdomainError::Authentication)?;
        let zone = self
            .closest_encloser
            .chain
            .last()
            .map_or(anchor_zone, |step| step.child_zone);
        let denial_zone = self
            .next_closer
            .chain
            .last()
            .map_or(anchor_zone, |step| step.child_zone);
        if zone != denial_zone
            || nsec.contains_type(39)
            || (nsec.contains_type(2) && !nsec.contains_type(6))
        {
            return Err(EncloserNxdomainError::InvalidEncloser);
        }
        ApexNxdomainProof {
            query_name: self.query_name,
            next_closer: self.next_closer,
            wildcard: self.wildcard,
        }
        .verify_with_closest(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
            Some(self.closest_encloser.query_name),
        )
        .map_err(EncloserNxdomainError::Denial)
    }
}
