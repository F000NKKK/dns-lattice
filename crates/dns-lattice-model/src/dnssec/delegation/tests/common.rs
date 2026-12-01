//! Shared signed fixtures for the positive delegation and denial-proof tests.
//!
//! Every value is owned so the two test modules can each borrow what they need
//! without duplicating key-generation and signing setup. `Party` never stores a
//! parsed `Dnskey` view; callers obtain one via `key()` so no self-referential
//! struct is needed. Signature bytes are owned `Vec<u8>` and each test rebuilds
//! the `Rrsig` views over stable locals.

use super::*;
use crate::dnssec::crypto::Sha256Digest;

/// Parent zone name (`example.com`).
pub(super) fn parent() -> Name {
    Name::from_ascii("example.com").unwrap()
}

/// Child zone name (`child.example.com`).
pub(super) fn child() -> Name {
    Name::from_ascii("child.example.com").unwrap()
}

/// Grandchild zone name (`sub.child.example.com`).
pub(super) fn grand() -> Name {
    Name::from_ascii("sub.child.example.com").unwrap()
}

/// Query name under the grandchild zone.
pub(super) fn query_name() -> Name {
    Name::from_ascii("www.sub.child.example.com").unwrap()
}

/// A keypair, its raw DNSKEY wire data and its zone.
pub(super) struct Party {
    /// Signing keypair used to produce RRSIG signature bytes.
    pub pair: Ed25519KeyPair,
    /// Raw DNSKEY wire data.
    pub wire: Vec<u8>,
    /// Zone name owned by this party.
    pub zone: Name,
}

impl Party {
    /// Builds a party for `zone` from a fixed seed.
    pub fn new(seed: u8, zone: Name) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let mut wire = vec![1, 1, 3, 15];
        wire.extend_from_slice(pair.public_key().as_ref());
        Self { pair, wire, zone }
    }

    /// Parses this party's DNSKEY view over its wire data.
    pub fn key(&self) -> Dnskey<'_> {
        Dnskey::parse(&self.wire).unwrap()
    }

    /// Key tag of this party's DNSKEY.
    pub fn key_tag(&self) -> u16 {
        self.key().key_tag().unwrap()
    }

    /// Builds a DS ResourceRecord authenticating `child` under this key.
    pub fn ds(&self, child: &Name) -> ResourceRecord {
        let key = self.key();
        let mut data = key.key_tag().unwrap().to_be_bytes().to_vec();
        data.extend_from_slice(&[15, 2]);
        data.extend(Sha256Digest.digest(child, &key));
        ResourceRecord {
            name: child.clone(),
            rtype: RecordType::Other(43),
            class: Class::In,
            ttl: 100,
            rdata: RData::Unknown { rtype: 43, data },
        }
    }

    /// Builds a DNSKEY ResourceRecord for this party.
    pub fn dnskey_rr(&self) -> ResourceRecord {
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

    /// Builds an RRSIG view with an empty `signature`; the caller signs and
    /// points `signature` at the resulting bytes.
    pub fn rrsig(&self, type_covered: u16, labels: u8, key_tag: u16) -> Rrsig<'static> {
        Rrsig {
            type_covered,
            algorithm: 15,
            labels,
            original_ttl: 100,
            expiration: 20,
            inception: 10,
            key_tag,
            signer: self.zone.clone(),
            signature: &[],
        }
    }
}

/// Owned material for one delegation step: DS RRset and signed DNSKEY RRset.
pub(super) struct Step {
    /// DS record signed by the parent key.
    pub ds: ResourceRecord,
    /// Parent signature bytes over the DS record.
    pub ds_signature: Vec<u8>,
    /// Child DNSKEY record authenticated by the DS.
    pub dnskey_rr: ResourceRecord,
    /// Child signature bytes over its DNSKEY record.
    pub dnskey_signature: Vec<u8>,
}

impl Party {
    /// Signs `child`'s DS RRset with `signer` and `child`'s DNSKEY RRset.
    pub fn step(&self, signer: &Party, child: &Party) -> Step {
        let ds = child.ds(&child.zone);
        let ds_rrset = std::slice::from_ref(&ds);
        let ds_sig = signer.rrsig(43, child.zone.label_count() as u8, signer.key_tag());
        let ds_signature = signer
            .pair
            .sign(
                &ds_sig
                    .signed_data(&child.zone, Class::In, ds_rrset)
                    .unwrap(),
            )
            .as_ref()
            .to_vec();

        let dnskey_rr = child.dnskey_rr();
        let key_rrset = std::slice::from_ref(&dnskey_rr);
        let key_sig = child.rrsig(48, child.zone.label_count() as u8, child.key_tag());
        let dnskey_signature = child
            .pair
            .sign(
                &key_sig
                    .signed_data(&child.zone, Class::In, key_rrset)
                    .unwrap(),
            )
            .as_ref()
            .to_vec();

        Step {
            ds,
            ds_signature,
            dnskey_rr,
            dnskey_signature,
        }
    }
}
