//! Low-level verification of a DS RRset using a previously authenticated key.

use crate::{Name, RData, RecordType, ResourceRecord};

use super::{
    Dnskey, DnskeyAuthenticationError, Ds, Rrsig, SignatureError,
    crypto::{DsDigest, SignatureVerifier},
};

/// Failure to verify the supplied DS RRset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsAuthenticationError {
    /// The proposed child is not strictly below the parent zone.
    InvalidDelegation,
    /// The RRset is empty, has the wrong type, or uses wildcard expansion.
    InvalidRrset,
    /// The RRSIG was not made by the claimed parent zone.
    WrongSigner,
    /// The RRSIG, key, time, canonical data, or signature check failed.
    Signature(SignatureError),
}

impl std::fmt::Display for DsAuthenticationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DS RRset authentication failed: {self:?}")
    }
}
impl std::error::Error for DsAuthenticationError {}

/// Verifies a DS RRset using a key already authenticated for `parent_zone`.
///
/// The caller must authenticate the parent DNSKEY in the DS RRset's class and
/// establish that `child` is an actual delegation owned by that parent. This function checks a single
/// RRSIG and confirms its signer, time, key, and covered RRset; it does not
/// perform DNS lookups, select a DS digest, validate absence of DS, handle
/// trust-anchor rollover, or build a chain. Passing an untrusted key or an
/// untrusted cryptographic backend does not establish DNSSEC trust.
#[allow(clippy::too_many_arguments)]
pub fn verify_ds_rrset(
    verifier: &(impl SignatureVerifier + ?Sized),
    parent_zone: &Name,
    parent_key: &Dnskey<'_>,
    child: &Name,
    rrset: &[ResourceRecord],
    signature: &Rrsig<'_>,
    now: u32,
) -> Result<(), DsAuthenticationError> {
    if child == parent_zone || !child.ends_with(parent_zone) {
        return Err(DsAuthenticationError::InvalidDelegation);
    }
    if rrset.is_empty()
        || signature.type_covered != 43
        || usize::from(signature.labels) != child.label_count()
    {
        return Err(DsAuthenticationError::InvalidRrset);
    }
    if signature.signer != *parent_zone {
        return Err(DsAuthenticationError::WrongSigner);
    }
    signature
        .verify_at(
            verifier,
            parent_zone,
            parent_key,
            child,
            rrset[0].class,
            rrset,
            now,
        )
        .map_err(DsAuthenticationError::Signature)
}

/// One caller-supplied, positive DS-to-DNSKEY delegation proof.
///
/// All records are untrusted inputs. The parent key and the fact of the
/// delegation must be established independently by the caller.
#[derive(Clone, Copy)]
pub struct DelegationProof<'a> {
    /// The DNS zone that signed the DS RRset.
    pub parent_zone: &'a Name,
    /// The already authenticated parent-zone key used for that signature.
    pub parent_key: &'a Dnskey<'a>,
    /// The delegated child zone and DS/DNSKEY owner.
    pub child_zone: &'a Name,
    /// DS records signed by the parent.
    pub ds_rrset: &'a [ResourceRecord],
    /// One parent signature over the DS RRset.
    pub ds_signature: &'a Rrsig<'a>,
    /// Child DNSKEY records signed by a key matching an authenticated DS.
    pub dnskey_rrset: &'a [ResourceRecord],
    /// One child signature over the DNSKEY RRset.
    pub dnskey_signature: &'a Rrsig<'a>,
}

/// Failure in a single positive DNSSEC delegation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationError {
    /// Parent verification of the DS RRset failed.
    Parent(DsAuthenticationError),
    /// Child DNSKEY and parent DS records use different DNS classes.
    ClassMismatch,
    /// No authenticated DS record uses the selected digest implementation.
    NoSupportedDs,
    /// None of the selected DS records authenticated the child DNSKEY RRset.
    Child(DnskeyAuthenticationError),
}

impl std::fmt::Display for DelegationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC delegation check failed: {self:?}")
    }
}
impl std::error::Error for DelegationError {}

impl DelegationProof<'_> {
    /// Verifies one positive delegation against an authenticated parent key.
    ///
    /// Exactly one DS digest algorithm, selected by the caller, is attempted;
    /// this function does not choose or downgrade digest policy. It checks
    /// only the supplied signatures and does not perform lookups, prove that
    /// this is an actual zone cut, process an absent DS, or validate answers.
    pub fn verify(
        &self,
        verifier: &(impl SignatureVerifier + ?Sized),
        digest: &(impl DsDigest + ?Sized),
        now: u32,
    ) -> Result<(), DelegationError> {
        verify_ds_rrset(
            verifier,
            self.parent_zone,
            self.parent_key,
            self.child_zone,
            self.ds_rrset,
            self.ds_signature,
            now,
        )
        .map_err(DelegationError::Parent)?;
        if self
            .dnskey_rrset
            .first()
            .is_some_and(|rr| rr.class != self.ds_rrset[0].class)
        {
            return Err(DelegationError::ClassMismatch);
        }
        let mut error = None;
        for rr in self.ds_rrset {
            let RData::Unknown { rtype: 43, data } = &rr.rdata else {
                continue;
            };
            let Some(ds) = Ds::parse(data) else { continue };
            if ds.digest_type != digest.digest_type() {
                continue;
            }
            match ds.verify_dnskey_rrset(
                digest,
                verifier,
                self.child_zone,
                self.dnskey_rrset,
                self.dnskey_signature,
                now,
            ) {
                Ok(()) => return Ok(()),
                Err(reason) => error = Some(reason),
            }
        }
        Err(error.map_or(DelegationError::NoSupportedDs, DelegationError::Child))
    }
}

/// Failure while checking a sequence of positive DNSSEC delegations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// A chain must contain at least one delegation.
    Empty,
    /// Each delegation must have exactly one caller-selected digest backend.
    DigestCount,
    /// A step does not continue from the previously authenticated zone.
    ParentZone {
        /// Zero-based delegation index.
        step: usize,
    },
    /// A step's parent key is not the trust anchor or a previously authenticated DNSKEY.
    ParentKey {
        /// Zero-based delegation index.
        step: usize,
    },
    /// A step's DS RRset is in a different class than the trust anchor.
    Class {
        /// Zero-based delegation index.
        step: usize,
    },
    /// Verification of one delegation failed.
    Delegation {
        /// Zero-based delegation index.
        step: usize,
        /// Why the delegation failed.
        error: DelegationError,
    },
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC positive chain check failed: {self:?}")
    }
}
impl std::error::Error for ChainError {}

/// Verifies a supplied sequence of positive delegations from a trusted DNSKEY.
///
/// Each step must continue the previous zone and use a parent key present in
/// the DNSKEY RRset authenticated by the preceding step. `anchor_zone`,
/// `anchor_key`, and `anchor_class` are trusted inputs. Digest implementations
/// are chosen explicitly, one per step, without automatic fallback.
///
/// The caller must establish that each step is an actual zone cut. This does
/// not discover records, prove unsigned delegations or authenticate the final
/// answer. It does not implement trust-anchor maintenance or rollover policy.
#[allow(clippy::too_many_arguments)]
pub fn verify_positive_chain(
    anchor_zone: &Name,
    anchor_key: &Dnskey<'_>,
    anchor_class: crate::Class,
    proofs: &[DelegationProof<'_>],
    digests: &[&dyn DsDigest],
    verifier: &(impl SignatureVerifier + ?Sized),
    now: u32,
) -> Result<(), ChainError> {
    if proofs.is_empty() {
        return Err(ChainError::Empty);
    }
    if proofs.len() != digests.len() {
        return Err(ChainError::DigestCount);
    }
    let mut current_zone = anchor_zone;
    let mut prior_keys: Option<&[ResourceRecord]> = None;
    for (step, (proof, digest)) in proofs.iter().zip(digests).enumerate() {
        if proof.parent_zone != current_zone {
            return Err(ChainError::ParentZone { step });
        }
        let trusted_key = match prior_keys {
            None => proof.parent_key.wire() == anchor_key.wire(),
            Some(keys) => keys.iter().any(|rr| {
                matches!(&rr.rdata, RData::Unknown { rtype: 48, data } if data == proof.parent_key.wire())
            }),
        };
        if !trusted_key {
            return Err(ChainError::ParentKey { step });
        }
        if proof
            .ds_rrset
            .first()
            .is_some_and(|rr| rr.class != anchor_class)
        {
            return Err(ChainError::Class { step });
        }
        proof
            .verify(verifier, *digest, now)
            .map_err(|error| ChainError::Delegation { step, error })?;
        current_zone = proof.child_zone;
        prior_keys = Some(proof.dnskey_rrset);
    }
    Ok(())
}

/// A directly answered positive RRset and a supplied DNSSEC chain.
///
/// All records and signatures are untrusted. The caller supplies and trusts
/// the anchor, verifies all zone cuts and provides exactly the RRset for the
/// requested name and type. Wildcard answers are intentionally unsupported.
#[derive(Clone, Copy)]
pub struct PositiveAnswerProof<'a> {
    /// Positive delegations from the anchor to the signing zone. Empty means
    /// the supplied anchor key itself signs the answer.
    pub chain: &'a [DelegationProof<'a>],
    /// Exact name requested by the client.
    pub query_name: &'a Name,
    /// Exact type requested by the client.
    pub query_type: RecordType,
    /// The direct answer RRset.
    pub rrset: &'a [ResourceRecord],
    /// One RRSIG covering the answer RRset.
    pub signature: &'a Rrsig<'a>,
}

/// Failure while checking a supplied positive DNSSEC answer proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositiveAnswerError {
    /// The supplied positive delegation chain failed verification.
    Chain(ChainError),
    /// The answer is empty or the signature does not cover the requested type.
    InvalidAnswer,
    /// Wildcard expansion requires additional denial-of-existence proofs.
    WildcardUnsupported,
    /// The answer signature does not name the final authenticated zone.
    WrongSigner,
    /// No DNSKEY in the final authenticated RRset matches the RRSIG.
    NoMatchingKey,
    /// A matching key failed signature, time, or canonical RRset verification.
    Signature(SignatureError),
}

impl std::fmt::Display for PositiveAnswerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC positive answer check failed: {self:?}")
    }
}
impl std::error::Error for PositiveAnswerError {}

impl PositiveAnswerProof<'_> {
    /// Checks the supplied positive chain and a direct, non-wildcard RRset.
    ///
    /// The caller must verify every actual zone cut and that the final zone
    /// is authoritative for the query; name suffix alone does not prove this.
    /// This does not validate CNAME/DNAME resolution chains, negative answers,
    /// wildcard expansion proofs, trust-anchor rollover, or cache lifetimes.
    /// It performs no DNS lookups and requires trusted crypto backends.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: crate::Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<(), PositiveAnswerError> {
        if self.chain.is_empty() {
            if !digests.is_empty() {
                return Err(PositiveAnswerError::Chain(ChainError::DigestCount));
            }
        } else {
            verify_positive_chain(
                anchor_zone,
                anchor_key,
                anchor_class,
                self.chain,
                digests,
                verifier,
                now,
            )
            .map_err(PositiveAnswerError::Chain)?;
        }
        if self.rrset.is_empty() || self.signature.type_covered != self.query_type.to_u16() {
            return Err(PositiveAnswerError::InvalidAnswer);
        }
        if usize::from(self.signature.labels) != self.query_name.label_count() {
            return Err(PositiveAnswerError::WildcardUnsupported);
        }
        let zone = self
            .chain
            .last()
            .map_or(anchor_zone, |last| last.child_zone);
        if self.signature.signer != *zone || !self.query_name.ends_with(zone) {
            return Err(PositiveAnswerError::WrongSigner);
        }
        let Some(last) = self.chain.last() else {
            if anchor_key.algorithm() != self.signature.algorithm
                || anchor_key.key_tag() != Some(self.signature.key_tag)
            {
                return Err(PositiveAnswerError::NoMatchingKey);
            }
            return self
                .signature
                .verify_at(
                    verifier,
                    zone,
                    anchor_key,
                    self.query_name,
                    anchor_class,
                    self.rrset,
                    now,
                )
                .map_err(PositiveAnswerError::Signature);
        };
        let mut last_error = None;
        for rr in last.dnskey_rrset {
            let RData::Unknown { rtype: 48, data } = &rr.rdata else {
                continue;
            };
            let Some(key) = Dnskey::parse(data) else {
                continue;
            };
            if key.algorithm() != self.signature.algorithm
                || key.key_tag() != Some(self.signature.key_tag)
            {
                continue;
            }
            match self.signature.verify_at(
                verifier,
                last.child_zone,
                &key,
                self.query_name,
                anchor_class,
                self.rrset,
                now,
            ) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.map_or(
            PositiveAnswerError::NoMatchingKey,
            PositiveAnswerError::Signature,
        ))
    }
}

/// Tests live in sibling files so this source stays under the 800-line limit.
#[cfg(all(test, feature = "dnssec-ring", feature = "dnssec-sha2"))]
mod tests;
