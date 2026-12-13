//! Shared signed-zone fixtures for the offline validator tests.
//!
//! Everything is owned and signatures are produced deterministically with a
//! seeded Ed25519 keypair, so tests assert exact outcomes without any network
//! access. `Chain` owns the parsed `Dnskey`/`Rrsig` values a
//! `DelegationProof` borrows, matching the pattern used by the existing
//! delegation tests.

use crate::dnssec::anchors::{TrustAnchor, TrustAnchorSet};
use crate::dnssec::config::DnssecConfig;
use crate::dnssec::crypto::{RingVerifier, Sha256Digest};
use crate::dnssec::delegation::DelegationProof;
use crate::dnssec::nsec3::hash::RingSha1;
use crate::dnssec::validator::{ValidationEvidence, ValidationResult, validate_response};
use crate::dnssec::{Dnskey, Rrsig};
use crate::{
    Class, Header, Message, Name, Opcode, Question, RData, Rcode, RecordType, ResourceRecord,
};
use ring::signature::{Ed25519KeyPair, KeyPair};

pub(super) const NOW: u32 = 15;
pub(super) const INCEPTION: u32 = 10;
pub(super) const EXPIRATION: u32 = 20;

pub(super) fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

/// RDATA bytes of a `RData::Unknown` record.
pub(super) fn rdata(rr: &ResourceRecord) -> &[u8] {
    match &rr.rdata {
        RData::Unknown { data, .. } => data,
        _ => &[],
    }
}

/// A deterministic signing party owning one zone.
pub(super) struct Party {
    pub(super) pair: Ed25519KeyPair,
    pub(super) wire: Vec<u8>,
    pub(super) zone: Name,
}

impl Party {
    pub(super) fn new(seed: u8, zone: &str) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let mut wire = vec![0x01, 0x01, 3, 15];
        wire.extend_from_slice(pair.public_key().as_ref());
        Self {
            pair,
            wire,
            zone: name(zone),
        }
    }

    pub(super) fn key(&self) -> Dnskey<'_> {
        Dnskey::parse(&self.wire).unwrap()
    }

    pub(super) fn key_tag(&self) -> u16 {
        self.key().key_tag().unwrap()
    }

    pub(super) fn anchor(&self) -> TrustAnchor {
        TrustAnchor::new(self.zone.clone(), self.wire.clone()).unwrap()
    }

    pub(super) fn config(&self) -> DnssecConfig {
        DnssecConfig::new(TrustAnchorSet::new(vec![self.anchor()]).unwrap())
    }

    pub(super) fn dnskey_rr(&self) -> ResourceRecord {
        ResourceRecord {
            name: self.zone.clone(),
            rtype: RecordType::Other(48),
            class: Class::In,
            ttl: 100,
            rdata: RData::Unknown {
                rtype: 48,
                data: self.wire.clone(),
            },
        }
    }

    pub(super) fn ds(&self, child: &Name) -> ResourceRecord {
        self.ds_with(child, 2, &Sha256Digest)
    }

    /// A DS record over `child`'s DNSKEY (the correct DS), default SHA-256.
    pub(super) fn ds_for(&self, child: &Party) -> ResourceRecord {
        self.ds_with_for(child, 2, &Sha256Digest)
    }

    /// A DS record over `child`'s DNSKEY with an explicit digest.
    pub(super) fn ds_with_for(
        &self,
        child: &Party,
        digest_type: u8,
        digest: &dyn crate::dnssec::crypto::DsDigest,
    ) -> ResourceRecord {
        let key = child.key();
        let mut data = key.key_tag().unwrap().to_be_bytes().to_vec();
        data.extend_from_slice(&[15, digest_type]);
        data.extend(digest.digest(&child.zone, &key));
        ResourceRecord {
            name: child.zone.clone(),
            rtype: RecordType::Other(43),
            class: Class::In,
            ttl: 100,
            rdata: RData::Unknown { rtype: 43, data },
        }
    }

    /// A DS record with an explicit digest type and implementation.
    pub(super) fn ds_with(
        &self,
        child: &Name,
        digest_type: u8,
        digest: &dyn crate::dnssec::crypto::DsDigest,
    ) -> ResourceRecord {
        let key = self.key();
        let mut data = key.key_tag().unwrap().to_be_bytes().to_vec();
        data.extend_from_slice(&[15, digest_type]);
        data.extend(digest.digest(child, &key));
        ResourceRecord {
            name: child.clone(),
            rtype: RecordType::Other(43),
            class: Class::In,
            ttl: 100,
            rdata: RData::Unknown { rtype: 43, data },
        }
    }

    /// An RRSIG record over `rrset` at `owner` using the current window.
    pub(super) fn sign(
        &self,
        owner: &Name,
        covered: u16,
        rrset: &[ResourceRecord],
    ) -> ResourceRecord {
        self.sign_window(
            owner,
            covered,
            rrset,
            INCEPTION,
            EXPIRATION,
            owner.labels().count() as u8,
        )
    }

    /// An RRSIG record with explicit window and label count.
    pub(super) fn sign_window(
        &self,
        owner: &Name,
        covered: u16,
        rrset: &[ResourceRecord],
        inception: u32,
        expiration: u32,
        labels: u8,
    ) -> ResourceRecord {
        let sig = Rrsig {
            type_covered: covered,
            algorithm: 15,
            labels,
            original_ttl: 100,
            expiration,
            inception,
            key_tag: self.key_tag(),
            signer: self.zone.clone(),
            signature: &[],
        };
        let canonical = sig.signed_data(owner, Class::In, rrset).unwrap();
        let signature = self.pair.sign(&canonical).as_ref().to_vec();
        let mut data = Vec::new();
        data.extend_from_slice(&sig.type_covered.to_be_bytes());
        data.extend_from_slice(&[sig.algorithm, sig.labels]);
        data.extend_from_slice(&sig.original_ttl.to_be_bytes());
        data.extend_from_slice(&sig.expiration.to_be_bytes());
        data.extend_from_slice(&sig.inception.to_be_bytes());
        data.extend_from_slice(&sig.key_tag.to_be_bytes());
        crate::message::encode_name(&self.zone, &mut data).unwrap();
        data.extend_from_slice(&signature);
        ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::Other(46),
            class: Class::In,
            ttl: 100,
            rdata: RData::Unknown { rtype: 46, data },
        }
    }

    /// Signs `rrset` with a forged (wrong) signature, still labelled valid.
    pub(super) fn sign_forged(
        &self,
        owner: &Name,
        covered: u16,
        rrset: &[ResourceRecord],
    ) -> ResourceRecord {
        let mut record = self.sign(owner, covered, rrset);
        if let RData::Unknown { data, .. } = &mut record.rdata
            && let Some(last) = data.last_mut()
        {
            *last ^= 0xFF;
        }
        record
    }
}

/// Owns the parsed chain values a `DelegationProof` borrows.
pub(super) struct Chain {
    pub(super) ds_rrset: Vec<ResourceRecord>,
    pub(super) ds_sig: Rrsig<'static>,
    pub(super) dnskey_rrset: Vec<ResourceRecord>,
    pub(super) dnskey_sig: Rrsig<'static>,
    pub(super) parent: Name,
    pub(super) child: Name,
    pub(super) parent_key: Dnskey<'static>,
}

impl Chain {
    pub(super) fn build(parent: &Party, child: &Party) -> Self {
        let ds = parent.ds_for(child);
        let ds_sig = parent.sign(&child.zone, 43, std::slice::from_ref(&ds));
        let dnskey = child.dnskey_rr();
        let dnskey_sig = child.sign(&child.zone, 48, std::slice::from_ref(&dnskey));
        Self {
            ds_rrset: vec![ds],
            ds_sig: Rrsig::parse(Box::leak(rdata(&ds_sig).to_vec().into_boxed_slice())).unwrap(),
            dnskey_rrset: vec![dnskey],
            dnskey_sig: Rrsig::parse(Box::leak(rdata(&dnskey_sig).to_vec().into_boxed_slice()))
                .unwrap(),
            parent: parent.zone.clone(),
            child: child.zone.clone(),
            parent_key: Dnskey::parse(parent.wire.clone().leak()).unwrap(),
        }
    }

    /// Builds a step with a caller-supplied DS RRset (e.g. SHA-1 + SHA-256).
    pub(super) fn build_with_ds(
        parent: &Party,
        child: &Party,
        ds_rrset: Vec<ResourceRecord>,
    ) -> Self {
        let ds_sig = parent.sign(&child.zone, 43, &ds_rrset);
        let dnskey = child.dnskey_rr();
        let dnskey_sig = child.sign(&child.zone, 48, std::slice::from_ref(&dnskey));
        Self {
            ds_rrset,
            ds_sig: Rrsig::parse(Box::leak(rdata(&ds_sig).to_vec().into_boxed_slice())).unwrap(),
            dnskey_rrset: vec![dnskey],
            dnskey_sig: Rrsig::parse(Box::leak(rdata(&dnskey_sig).to_vec().into_boxed_slice()))
                .unwrap(),
            parent: parent.zone.clone(),
            child: child.zone.clone(),
            parent_key: Dnskey::parse(parent.wire.clone().leak()).unwrap(),
        }
    }

    pub(super) fn proof(&self) -> DelegationProof<'_> {
        DelegationProof {
            parent_zone: &self.parent,
            parent_key: &self.parent_key,
            child_zone: &self.child,
            ds_rrset: &self.ds_rrset,
            ds_signature: &self.ds_sig,
            dnskey_rrset: &self.dnskey_rrset,
            dnskey_signature: &self.dnskey_sig,
        }
    }
}

/// A DNS message builder.
pub(super) fn message(
    question: &Question,
    answers: Vec<ResourceRecord>,
    authorities: Vec<ResourceRecord>,
    rcode: Rcode,
) -> Message {
    Message {
        header: Header {
            id: 1,
            qr: true,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: true,
            authenticated_data: false,
            checking_disabled: false,
            rcode,
        },
        questions: vec![question.clone()],
        answers,
        authorities,
        additionals: Vec::new(),
    }
}

/// Runs one validation with the standard backends.
pub(super) fn run(
    response: &Message,
    question: &Question,
    evidence: &ValidationEvidence<'_>,
    config: &DnssecConfig,
    proofs: Option<&crate::dnssec::validator::NegativeProof<'_>>,
    cd: bool,
) -> ValidationResult {
    validate_response(
        response,
        question,
        evidence,
        proofs,
        config,
        &[&Sha256Digest],
        &RingVerifier,
        &RingSha1,
        cd,
    )
}

/// Builds a canonical NSEC type bitmap for the given numeric types.
pub(super) fn nsec_bitmap(types: &[u16]) -> Vec<u8> {
    let mut sorted: Vec<u16> = types.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    let mut index = 0;
    while index < sorted.len() {
        let window = (sorted[index] >> 8) as u8;
        let mut bits = [0u8; 32];
        let mut highest = 0usize;
        while index < sorted.len() && (sorted[index] >> 8) as u8 == window {
            let low = (sorted[index] & 0xff) as usize;
            bits[low / 8] |= 0x80 >> (low % 8);
            highest = low / 8;
            index += 1;
        }
        out.push(window);
        out.push((highest + 1) as u8);
        out.extend_from_slice(&bits[..=highest]);
    }
    out
}

/// Builds NSEC RDATA with an uncompressed next name and type bitmap.
pub(super) fn nsec_rdata(next: &Name, types: &[u16]) -> Vec<u8> {
    let mut data = Vec::new();
    crate::message::encode_name(next, &mut data).unwrap();
    data.extend(nsec_bitmap(types));
    data
}

/// Labels of an NSEC3 owner: base32hex(lowercase) of `hash`.
pub(super) fn nsec3_owner_label(hash: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut available = 0u8;
    for &byte in hash {
        bits = (bits << 8) | u32::from(byte);
        available += 8;
        while available >= 5 {
            available -= 5;
            out.push(ALPHABET[((bits >> available) & 0x1f) as usize]);
        }
    }
    if available > 0 {
        out.push(ALPHABET[((bits << (5 - available)) & 0x1f) as usize]);
    }
    out
}

/// Builds NSEC3 RDATA.
pub(super) fn nsec3_rdata(
    iterations: u16,
    flags: u8,
    salt: &[u8],
    next_hash: &[u8],
    types: &[u16],
) -> Vec<u8> {
    let mut data = vec![1, flags];
    data.extend_from_slice(&iterations.to_be_bytes());
    data.push(salt.len() as u8);
    data.extend_from_slice(salt);
    data.push(next_hash.len() as u8);
    data.extend_from_slice(next_hash);
    data.extend(nsec_bitmap(types));
    data
}

/// Hash `name` with the ring SHA-1 backend for `iterations` and `salt`.
pub(super) fn nsec3_hash(name: &Name, iterations: u16, salt: &[u8]) -> Vec<u8> {
    let rdata = nsec3_rdata(iterations, 0, salt, &[0u8; 20], &[]);
    let record = crate::dnssec::nsec3::Nsec3::parse(Box::leak(rdata.into_boxed_slice())).unwrap();
    record.hash_name(name, &RingSha1, iterations).unwrap()
}

/// Builds a signed proof record set for `rrset` at `owner`.
pub(super) fn signed_proof(
    party: &Party,
    owner: &Name,
    rrset: Vec<ResourceRecord>,
) -> (Vec<ResourceRecord>, Vec<ResourceRecord>) {
    let sig = party.sign(owner, rrset[0].rtype.to_u16(), &rrset);
    (rrset, vec![sig])
}

/// An NSEC record with a given owner, next name and type bitmap.
pub(super) fn nsec_record(owner: &Name, next: &Name, types: &[u16]) -> ResourceRecord {
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 60,
        rdata: RData::Unknown {
            rtype: 47,
            data: nsec_rdata(next, types),
        },
    }
}

/// An NSEC3 record whose owner label is derived from `record.name`.
pub(super) fn nsec3_record(
    hash: &[u8],
    iterations: u16,
    flags: u8,
    salt: &[u8],
    next_hash: &[u8],
    types: &[u16],
) -> ResourceRecord {
    ResourceRecord {
        name: Name::from_labels([nsec3_owner_label(hash).as_slice()]).unwrap(),
        rtype: RecordType::Other(50),
        class: Class::In,
        ttl: 60,
        rdata: RData::Unknown {
            rtype: 50,
            data: nsec3_rdata(iterations, flags, salt, next_hash, types),
        },
    }
}

/// A NSEC3 owner/next-hash pair that strictly brackets `target` without the
/// wraparound branch: `owner < target < next` in unsigned lexicographic order.
///
/// The pair is derived by borrowing the highest differing byte position, so it
/// exercises a real, non-vacuous interval rather than an all-covering range.
pub(super) fn covering_interval(target: &[u8]) -> (Vec<u8>, Vec<u8>) {
    // Find the first byte that lets owner differ downward and next upward.
    let mut owner = target.to_vec();
    let mut next = target.to_vec();
    let mut raised = false;
    for index in (0..target.len()).rev() {
        if target[index] < u8::MAX {
            next[index] = target[index] + 1;
            next.truncate(index + 1);
            raised = true;
            break;
        }
    }
    if !raised {
        next = vec![0xff; target.len()];
    }
    let mut lowered = false;
    for index in (0..target.len()).rev() {
        if target[index] > 0 {
            owner[index] = target[index] - 1;
            owner.truncate(index + 1);
            lowered = true;
            break;
        }
    }
    if !lowered {
        owner = vec![0u8; target.len()];
    }
    assert!(owner.as_slice() < target && target < next.as_slice());
    (owner, next)
}

/// Builds a single NSEC `owner -> next` whose open interval covers `name`,
/// using the supplied ordered owner list (canonical order) extended with the
/// zone apex; returns the NSEC record owned at the predecessor of `name`.
///
/// Realistic chain intervals: `next` is the successor of `name` among the
/// owners, and `owner` is the owner immediately below `name`. Wrap at the end
/// of the zone uses the apex owner.
pub(super) fn nsec_covering(
    zone: &Name,
    owners: &[Name],
    name: &Name,
    bitmap: &[u16],
) -> ResourceRecord {
    let mut ordered: Vec<Name> = owners.to_vec();
    ordered.push(zone.clone());
    ordered.sort_by(crate::dnssec::nsec::canonical_cmp);
    ordered.dedup();
    let mut next = None;
    let mut owner = zone.clone();
    for candidate in &ordered {
        if crate::dnssec::nsec::canonical_cmp(candidate, name).is_lt() {
            owner = candidate.clone();
        }
        if crate::dnssec::nsec::canonical_cmp(candidate, name).is_gt() {
            next = Some(candidate.clone());
            break;
        }
    }
    let next = next.unwrap_or_else(|| zone.clone());
    nsec_record(&owner, &next, bitmap)
}
