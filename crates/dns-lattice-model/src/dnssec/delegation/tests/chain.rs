//! Positive delegation, chain and direct-answer proofs.
//!
//! Fixtures come from [`super::common`]; this module owns the two-delegation
//! chain and asserts on `verify_positive_chain`, [`DelegationProof`] and
//! [`PositiveAnswerProof`], including the delegation-error cases.

use super::common::{self, Party, Step};
use super::*;
use crate::dnssec::crypto::{DsDigest, Sha256Digest, Sha384Digest};

/// Builds the chain fixture and returns every borrowing input it needs.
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
fn positive_delegation_requires_both_authenticated_rrsets() {
    let f = Fixture::build();
    let (parent, child, grand) = (common::parent(), common::child(), common::grand());
    let parent_key = f.parent.key();
    let child_key = f.child.key();
    let grand_key = f.grand.key();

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
    assert_eq!(proof.verify(&RingVerifier, &Sha256Digest, 10), Ok(()));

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
    let digests: [&dyn DsDigest; 2] = [&Sha256Digest, &Sha256Digest];
    assert_eq!(
        verify_positive_chain(
            &parent,
            &parent_key,
            Class::In,
            &chain,
            &digests,
            &RingVerifier,
            10
        ),
        Ok(())
    );
    assert_eq!(
        verify_positive_chain(
            &parent,
            &child_key,
            Class::In,
            &chain,
            &digests,
            &RingVerifier,
            10
        ),
        Err(ChainError::ParentKey { step: 0 })
    );
    assert_eq!(
        verify_positive_chain(
            &parent,
            &parent_key,
            Class::Ch,
            &chain,
            &digests,
            &RingVerifier,
            10
        ),
        Err(ChainError::Class { step: 0 })
    );
    assert_eq!(
        verify_positive_chain(
            &parent,
            &parent_key,
            Class::In,
            &chain,
            &digests[..1],
            &RingVerifier,
            10
        ),
        Err(ChainError::DigestCount)
    );
    let impostor = DelegationProof {
        parent_key: &parent_key,
        ..chain[1]
    };
    let broken = [proof, impostor];
    assert_eq!(
        verify_positive_chain(
            &parent,
            &parent_key,
            Class::In,
            &broken,
            &digests,
            &RingVerifier,
            10
        ),
        Err(ChainError::ParentKey { step: 1 })
    );
    let wrong_zone = DelegationProof {
        parent_zone: &grand,
        ..chain[1]
    };
    let broken_zone = [proof, wrong_zone];
    assert_eq!(
        verify_positive_chain(
            &parent,
            &parent_key,
            Class::In,
            &broken_zone,
            &digests,
            &RingVerifier,
            10
        ),
        Err(ChainError::ParentZone { step: 1 })
    );
    assert_eq!(
        verify_positive_chain(&parent, &parent_key, Class::In, &[], &[], &RingVerifier, 10),
        Err(ChainError::Empty)
    );

    // Direct, non-wildcard answer signed by the grandchild key.
    let query_name = common::query_name();
    let answer_rr = [ResourceRecord {
        name: query_name.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 30,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    }];
    let mut answer_sig = f.grand.rrsig(1, 5, grand_key.key_tag().unwrap());
    let answer_bytes = f.grand.pair.sign(
        &answer_sig
            .signed_data(&query_name, Class::In, &answer_rr)
            .unwrap(),
    );
    answer_sig.signature = answer_bytes.as_ref();
    let answer = PositiveAnswerProof {
        chain: &chain,
        query_name: &query_name,
        query_type: RecordType::A,
        rrset: &answer_rr,
        signature: &answer_sig,
    };
    assert_eq!(
        answer.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Ok(())
    );
    let direct = PositiveAnswerProof {
        chain: &[],
        ..answer
    };
    assert_eq!(
        direct.verify(&grand, &grand_key, Class::In, &[], &RingVerifier, 10),
        Ok(())
    );
    assert_eq!(
        direct.verify(&grand, &parent_key, Class::In, &[], &RingVerifier, 10),
        Err(PositiveAnswerError::NoMatchingKey)
    );
    assert_eq!(
        direct.verify(&grand, &grand_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::Chain(ChainError::DigestCount))
    );
    let mut changed_answer = answer_rr.clone();
    changed_answer[0].rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2));
    let forged = PositiveAnswerProof {
        rrset: &changed_answer,
        ..answer
    };
    assert_eq!(
        forged.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::Signature(SignatureError::Crypto(
            CryptoError::InvalidSignature
        )))
    );
    let wrong_type = PositiveAnswerProof {
        query_type: RecordType::Aaaa,
        ..answer
    };
    assert_eq!(
        wrong_type.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::InvalidAnswer)
    );
    let mut wildcard_sig = answer_sig.clone();
    wildcard_sig.labels -= 1;
    let wildcard = PositiveAnswerProof {
        signature: &wildcard_sig,
        ..answer
    };
    assert_eq!(
        wildcard.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::WildcardUnsupported)
    );
    let mut expired_sig = answer_sig.clone();
    expired_sig.inception = 1;
    expired_sig.expiration = 9;
    let expired = PositiveAnswerProof {
        signature: &expired_sig,
        ..answer
    };
    assert_eq!(
        expired.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::Signature(
            SignatureError::OutsideValidityPeriod
        ))
    );
    let mut wrong_signer_sig = answer_sig.clone();
    wrong_signer_sig.signer = child.clone();
    let wrong_signer = PositiveAnswerProof {
        signature: &wrong_signer_sig,
        ..answer
    };
    assert_eq!(
        wrong_signer.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::WrongSigner)
    );
    let other_name = Name::from_ascii("other.sub.child.example.com").unwrap();
    let other_query = PositiveAnswerProof {
        query_name: &other_name,
        ..answer
    };
    assert_eq!(
        other_query.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::Signature(SignatureError::Canonical(
            super::super::super::CanonicalError::InvalidRecord
        )))
    );
    let mut missing_key_sig = answer_sig.clone();
    missing_key_sig.key_tag = missing_key_sig.key_tag.wrapping_add(1);
    let missing_key = PositiveAnswerProof {
        signature: &missing_key_sig,
        ..answer
    };
    assert_eq!(
        missing_key.verify(&parent, &parent_key, Class::In, &digests, &RingVerifier, 10),
        Err(PositiveAnswerError::NoMatchingKey)
    );

    // Delegation-error cases handled by the shared positive-delegation path.
    assert_eq!(
        proof.verify(&RingVerifier, &Sha384Digest, 10),
        Err(DelegationError::NoSupportedDs)
    );
    assert!(matches!(
        proof.verify(&RingVerifier, &Sha256Digest, 21),
        Err(DelegationError::Parent(DsAuthenticationError::Signature(
            SignatureError::OutsideValidityPeriod
        )))
    ));
    let mut changed_ds = [ds_set[0].clone()];
    if let RData::Unknown { data, .. } = &mut changed_ds[0].rdata {
        data.push(0);
    }
    let forged_ds = DelegationProof {
        ds_rrset: &changed_ds,
        ..proof
    };
    assert!(matches!(
        forged_ds.verify(&RingVerifier, &Sha256Digest, 10),
        Err(DelegationError::Parent(DsAuthenticationError::Signature(
            SignatureError::Crypto(CryptoError::InvalidSignature)
        )))
    ));
    let mut bad_key_sig = key_sig.clone();
    bad_key_sig.signature = &[0; 64];
    let forged_key_sig = DelegationProof {
        dnskey_signature: &bad_key_sig,
        ..proof
    };
    assert!(matches!(
        forged_key_sig.verify(&RingVerifier, &Sha256Digest, 10),
        Err(DelegationError::Child(
            DnskeyAuthenticationError::Signature(SignatureError::Crypto(
                CryptoError::InvalidSignature
            ))
        ))
    ));
    let mut wrong_class = [key_set[0].clone()];
    wrong_class[0].class = Class::Ch;
    assert_eq!(
        DelegationProof {
            dnskey_rrset: &wrong_class,
            ..proof
        }
        .verify(&RingVerifier, &Sha256Digest, 10),
        Err(DelegationError::ClassMismatch)
    );
    let mut changed = [key_set[0].clone()];
    if let RData::Unknown { data, .. } = &mut changed[0].rdata {
        data.push(0);
    }
    assert!(matches!(
        DelegationProof {
            dnskey_rrset: &changed,
            ..proof
        }
        .verify(&RingVerifier, &Sha256Digest, 10),
        Err(DelegationError::Child(
            DnskeyAuthenticationError::NoMatchingKey
        ))
    ));
}
