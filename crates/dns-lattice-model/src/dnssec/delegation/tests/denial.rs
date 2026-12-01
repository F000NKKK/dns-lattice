//! NSEC-based denial proofs (NODATA, insecure delegation, apex NXDOMAIN) run
//! against the same two-delegation chain used by [`super::chain`].
//!
//! Fixtures come from [`super::common`]; this module only adds the signed NSEC
//! records it needs and asserts on the [`crate::dnssec::nsec`] proofs.

use super::common::{self, Party, Step};
use super::*;
use crate::dnssec::crypto::DsDigest;

/// Builds the chain fixture shared with the positive-chain test.
struct Fixture {
    parent: Party,
    child: Party,
    grand: Party,
    first: Step,
    second: Step,
}

impl Fixture {
    fn build() -> Self {
        let parent = Party::new(31, common::parent());
        let child = Party::new(32, common::child());
        let grand = Party::new(33, common::grand());
        let first = Party::step(&parent, &parent, &child);
        let second = Party::step(&child, &child, &grand);
        Self {
            parent,
            child,
            grand,
            first,
            second,
        }
    }
}

#[test]
fn nsec_denial_proofs_require_the_authenticated_chain() {
    let f = Fixture::build();
    let (parent, child, grand) = (common::parent(), common::child(), common::grand());
    let parent_key = f.parent.key();
    let child_key = f.child.key();
    let grand_key = f.grand.key();
    let digests: [&dyn DsDigest; 2] = [&Sha256Digest, &Sha256Digest];

    let ds_set = [f.first.ds.clone()];
    let key_set = [f.first.dnskey_rr.clone()];
    let mut ds_sig = f.parent.rrsig(43, 3, parent_key.key_tag().unwrap());
    ds_sig.signature = &f.first.ds_signature;
    let mut key_sig = f.child.rrsig(48, 3, child_key.key_tag().unwrap());
    key_sig.signature = &f.first.dnskey_signature;
    let proof = DelegationProof {
        parent_zone: &parent,
        parent_key: &parent_key,
        child_zone: &child,
        ds_rrset: &ds_set,
        ds_signature: &ds_sig,
        dnskey_rrset: &key_set,
        dnskey_signature: &key_sig,
    };
    let grand_ds = [f.second.ds.clone()];
    let grand_keys = [f.second.dnskey_rr.clone()];
    let mut grand_ds_sig = f.child.rrsig(43, 4, child_key.key_tag().unwrap());
    grand_ds_sig.signature = &f.second.ds_signature;
    let mut grand_key_sig = f.grand.rrsig(48, 4, grand_key.key_tag().unwrap());
    grand_key_sig.signature = &f.second.dnskey_signature;
    let second = DelegationProof {
        parent_zone: &child,
        parent_key: &child_key,
        child_zone: &grand,
        ds_rrset: &grand_ds,
        ds_signature: &grand_ds_sig,
        dnskey_rrset: &grand_keys,
        dnskey_signature: &grand_key_sig,
    };
    let chain = [proof, second];
    let query_name = common::query_name();

    // Signed exact-owner NSEC: A exists, AAAA and CNAME do not.
    let mut nsec_wire = Vec::new();
    crate::message::encode_name(&grand, &mut nsec_wire).unwrap();
    nsec_wire.extend_from_slice(&[0, 6, 0x40, 0, 0, 0, 0, 3]);
    let nsec_rr = [ResourceRecord {
        name: query_name.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown {
            rtype: 47,
            data: nsec_wire,
        },
    }];
    let mut nsec_sig = f.grand.rrsig(47, 5, grand_key.key_tag().unwrap());
    let nsec_bytes = f.grand.pair.sign(
        &nsec_sig
            .signed_data(&query_name, Class::In, &nsec_rr)
            .unwrap(),
    );
    nsec_sig.signature = nsec_bytes.as_ref();
    let nodata = super::super::super::nsec::NodataProof {
        chain: &chain,
        query_name: &query_name,
        query_type: RecordType::Aaaa,
        nsec_rrset: &nsec_rr,
        signature: &nsec_sig,
    };
    use super::super::super::nsec::NodataError;
    assert_eq!(
        nodata.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Ok(())
    );
    let direct_nodata = super::super::super::nsec::NodataProof {
        chain: &[],
        ..nodata
    };
    assert_eq!(
        direct_nodata.verify(&grand, &grand_key, Class::In, &[], &RingVerifier, 10),
        Ok(())
    );
    let present = super::super::super::nsec::NodataProof {
        query_type: RecordType::A,
        ..nodata
    };
    assert_eq!(
        present.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(NodataError::TypeExists)
    );
    let any = super::super::super::nsec::NodataProof {
        query_type: RecordType::Other(255),
        ..nodata
    };
    assert_eq!(
        any.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(NodataError::UnsupportedQuery)
    );
    let mut changed_nsec = nsec_rr.clone();
    if let RData::Unknown { data, .. } = &mut changed_nsec[0].rdata {
        data[1] ^= 1;
    }
    let tampered = super::super::super::nsec::NodataProof {
        nsec_rrset: &changed_nsec,
        ..nodata
    };
    assert_eq!(
        tampered.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(NodataError::Authentication(PositiveAnswerError::Signature(
            SignatureError::Crypto(CryptoError::InvalidSignature)
        )))
    );
    let mut cname_rr = nsec_rr.clone();
    if let RData::Unknown { data, .. } = &mut cname_rr[0].rdata {
        let offset = data.len() - 6;
        data[offset] |= 0x04;
    }
    let mut cname_sig = nsec_sig.clone();
    let cname_signed = f.grand.pair.sign(
        &cname_sig
            .signed_data(&query_name, Class::In, &cname_rr)
            .unwrap(),
    );
    cname_sig.signature = cname_signed.as_ref();
    let cname = super::super::super::nsec::NodataProof {
        nsec_rrset: &cname_rr,
        signature: &cname_sig,
        ..nodata
    };
    assert_eq!(
        cname.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(NodataError::TypeExists)
    );
    let mut delegation_rr = nsec_rr.clone();
    if let RData::Unknown { data, .. } = &mut delegation_rr[0].rdata {
        let offset = data.len() - 6;
        data[offset] |= 0x20;
    }
    let mut delegation_sig = nsec_sig.clone();
    let delegation_signed = f.grand.pair.sign(
        &delegation_sig
            .signed_data(&query_name, Class::In, &delegation_rr)
            .unwrap(),
    );
    delegation_sig.signature = delegation_signed.as_ref();
    let delegation = super::super::super::nsec::NodataProof {
        nsec_rrset: &delegation_rr,
        signature: &delegation_sig,
        ..nodata
    };
    assert_eq!(
        delegation.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(NodataError::DelegationUnsupported)
    );
    use super::super::super::nsec::{InsecureDelegationError, InsecureDelegationProof};
    let ds_query = super::super::super::nsec::NodataProof {
        query_type: RecordType::Other(43),
        ..delegation
    };
    assert_eq!(
        InsecureDelegationProof { nsec: ds_query }.verify(
            &parent,
            &parent_key,
            Class::In,
            &digests,
            &RingVerifier,
            10
        ),
        Ok(())
    );
    let direct_ds = super::super::super::nsec::NodataProof {
        chain: &[],
        ..ds_query
    };
    assert_eq!(
        InsecureDelegationProof { nsec: direct_ds }.verify(
            &grand,
            &grand_key,
            Class::In,
            &[],
            &RingVerifier,
            10
        ),
        Ok(())
    );
    assert_eq!(
        InsecureDelegationProof { nsec: delegation }.verify(
            &parent,
            &parent_key,
            Class::In,
            &digests,
            &RingVerifier,
            10
        ),
        Err(InsecureDelegationError::InvalidQuery)
    );
    let forged_delegation = super::super::super::nsec::NodataProof {
        query_type: RecordType::Other(43),
        ..tampered
    };
    assert!(matches!(
        InsecureDelegationProof {
            nsec: forged_delegation
        }
        .verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(InsecureDelegationError::Authentication(
            NodataError::Authentication(PositiveAnswerError::Signature(SignatureError::Crypto(
                CryptoError::InvalidSignature
            )))
        ))
    ));
    for (from_end, bit) in [(6, 0x04), (2, 0x01)] {
        // CNAME and DNAME
        let mut alias_rr = delegation_rr.clone();
        if let RData::Unknown { data, .. } = &mut alias_rr[0].rdata {
            let offset = data.len() - from_end;
            data[offset] |= bit;
        }
        let mut alias_sig = nsec_sig.clone();
        let alias_signed = f.grand.pair.sign(
            &alias_sig
                .signed_data(&query_name, Class::In, &alias_rr)
                .unwrap(),
        );
        alias_sig.signature = alias_signed.as_ref();
        let alias = super::super::super::nsec::NodataProof {
            nsec_rrset: &alias_rr,
            signature: &alias_sig,
            ..ds_query
        };
        assert_eq!(
            InsecureDelegationProof { nsec: alias }.verify(
                &parent,
                &parent_key,
                Class::In,
                &digests,
                &RingVerifier,
                10
            ),
            Err(InsecureDelegationError::InvalidBitmap)
        );
    }
    let no_ns = super::super::super::nsec::NodataProof {
        query_type: RecordType::Other(43),
        ..nodata
    };
    assert_eq!(
        InsecureDelegationProof { nsec: no_ns }.verify(
            &parent,
            &parent_key,
            Class::In,
            &digests,
            &RingVerifier,
            10
        ),
        Err(InsecureDelegationError::InvalidBitmap)
    );
    let mut soa_rr = delegation_rr.clone();
    if let RData::Unknown { data, .. } = &mut soa_rr[0].rdata {
        let offset = data.len() - 6;
        data[offset] |= 0x02;
    }
    let mut soa_sig = nsec_sig.clone();
    let soa_signed = f.grand.pair.sign(
        &soa_sig
            .signed_data(&query_name, Class::In, &soa_rr)
            .unwrap(),
    );
    soa_sig.signature = soa_signed.as_ref();
    let soa = super::super::super::nsec::NodataProof {
        nsec_rrset: &soa_rr,
        signature: &soa_sig,
        ..ds_query
    };
    assert_eq!(
        InsecureDelegationProof { nsec: soa }.verify(
            &parent,
            &parent_key,
            Class::In,
            &digests,
            &RingVerifier,
            10
        ),
        Err(InsecureDelegationError::InvalidBitmap)
    );
    let mut ds_present_rr = delegation_rr.clone();
    if let RData::Unknown { data, .. } = &mut ds_present_rr[0].rdata {
        let offset = data.len() - 1;
        data[offset] |= 0x10;
    }
    let mut ds_present_sig = nsec_sig.clone();
    let ds_present_signed = f.grand.pair.sign(
        &ds_present_sig
            .signed_data(&query_name, Class::In, &ds_present_rr)
            .unwrap(),
    );
    ds_present_sig.signature = ds_present_signed.as_ref();
    let ds_present = super::super::super::nsec::NodataProof {
        nsec_rrset: &ds_present_rr,
        signature: &ds_present_sig,
        ..ds_query
    };
    assert_eq!(
        InsecureDelegationProof { nsec: ds_present }.verify(
            &parent,
            &parent_key,
            Class::In,
            &digests,
            &RingVerifier,
            10
        ),
        Err(InsecureDelegationError::InvalidBitmap)
    );
    // Both names are covered by one signed NSEC from the zone apex to z.
    let missing_name = Name::from_ascii("m.sub.child.example.com").unwrap();
    let next_name = Name::from_ascii("z.sub.child.example.com").unwrap();
    let mut apex_wire = Vec::new();
    crate::message::encode_name(&next_name, &mut apex_wire).unwrap();
    apex_wire.extend_from_slice(&[0, 6, 0x22, 0, 0, 0, 0, 3]);
    let apex_rr = [ResourceRecord {
        name: grand.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 100,
        rdata: RData::Unknown {
            rtype: 47,
            data: apex_wire,
        },
    }];
    let mut apex_sig = f.grand.rrsig(47, 4, grand_key.key_tag().unwrap());
    let apex_bytes = f
        .grand
        .pair
        .sign(&apex_sig.signed_data(&grand, Class::In, &apex_rr).unwrap());
    apex_sig.signature = apex_bytes.as_ref();
    let apex_nsec = super::super::super::nsec::NodataProof {
        chain: &chain,
        query_name: &grand,
        query_type: RecordType::Other(47),
        nsec_rrset: &apex_rr,
        signature: &apex_sig,
    };
    use super::super::super::nsec::{ApexNxdomainError, ApexNxdomainProof};
    let nx = ApexNxdomainProof {
        query_name: &missing_name,
        next_closer: apex_nsec,
        wildcard: apex_nsec,
    };
    assert_eq!(
        nx.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Ok(())
    );
    let direct_nsec = super::super::super::nsec::NodataProof {
        chain: &[],
        ..apex_nsec
    };
    let direct_nx = ApexNxdomainProof {
        query_name: &missing_name,
        next_closer: direct_nsec,
        wildcard: direct_nsec,
    };
    assert_eq!(
        direct_nx.verify(&grand, &grand_key, Class::In, &[], &RingVerifier, 10),
        Ok(())
    );
    let outside = Name::from_ascii("elsewhere.invalid").unwrap();
    let outside_proof = ApexNxdomainProof {
        query_name: &outside,
        ..nx
    };
    assert_eq!(
        outside_proof.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(ApexNxdomainError::InvalidInput)
    );
    let later_owner = Name::from_ascii("a.sub.child.example.com").unwrap();
    let mut later_rr = apex_rr.clone();
    later_rr[0].name = later_owner.clone();
    let mut later_sig = apex_sig.clone();
    later_sig.labels = 5;
    let later_bytes = f.grand.pair.sign(
        &later_sig
            .signed_data(&later_owner, Class::In, &later_rr)
            .unwrap(),
    );
    later_sig.signature = later_bytes.as_ref();
    let later_nsec = super::super::super::nsec::NodataProof {
        query_name: &later_owner,
        nsec_rrset: &later_rr,
        signature: &later_sig,
        ..apex_nsec
    };
    let missing_wildcard = ApexNxdomainProof {
        query_name: &missing_name,
        next_closer: apex_nsec,
        wildcard: later_nsec,
    };
    assert_eq!(
        missing_wildcard.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(ApexNxdomainError::NotCovered)
    );
    let mut ent_rr = apex_rr.clone();
    let mut ent_wire = Vec::new();
    crate::message::encode_name(
        &Name::from_ascii("kid.m.sub.child.example.com").unwrap(),
        &mut ent_wire,
    )
    .unwrap();
    ent_wire.extend_from_slice(&[0, 6, 0x22, 0, 0, 0, 0, 3]);
    ent_rr[0].rdata = RData::Unknown {
        rtype: 47,
        data: ent_wire,
    };
    let mut ent_sig = apex_sig.clone();
    let ent_bytes = f
        .grand
        .pair
        .sign(&ent_sig.signed_data(&grand, Class::In, &ent_rr).unwrap());
    ent_sig.signature = ent_bytes.as_ref();
    let ent_nsec = super::super::super::nsec::NodataProof {
        nsec_rrset: &ent_rr,
        signature: &ent_sig,
        ..apex_nsec
    };
    let ent = ApexNxdomainProof {
        query_name: &missing_name,
        next_closer: ent_nsec,
        wildcard: ent_nsec,
    };
    assert_eq!(
        ent.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(ApexNxdomainError::EmptyNonterminalUnsupported)
    );
}
