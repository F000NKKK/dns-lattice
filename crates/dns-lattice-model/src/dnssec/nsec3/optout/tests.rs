use super::*;
use crate::dnssec::{Rrsig, crypto::RingVerifier};
use crate::{RData, RecordType, ResourceRecord};
use ring::signature::{Ed25519KeyPair, KeyPair};

struct TestHasher;
impl Nsec3Hasher for TestHasher {
    fn algorithm(&self) -> u8 {
        222
    }
    fn digest(&self, data: &[u8], _: &[u8]) -> Vec<u8> {
        vec![match data.get(1) {
            Some(b'a') => 0x40,
            Some(b'm') => 0x80,
            _ => 0xf0,
        }]
    }
}

#[test]
fn checks_signed_optout_and_rejects_missing_flag_or_bad_interval() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[10; 32]).unwrap();
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&key_wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let owner = Name::from_ascii("80.example").unwrap();
    let closest = Name::from_ascii("a.example").unwrap();
    let delegation = Name::from_ascii("m.a.example").unwrap();
    let rrset = [ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(50),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown {
            rtype: 50,
            data: vec![222, 1, 0, 0, 0, 1, 0xa0],
        },
    }];
    let mut sig = Rrsig {
        type_covered: 50,
        algorithm: 15,
        labels: 2,
        original_ttl: 30,
        expiration: 20,
        inception: 10,
        key_tag: key.key_tag().unwrap(),
        signer: zone.clone(),
        signature: &[],
    };
    let bytes = pair.sign(&sig.signed_data(&owner, Class::In, &rrset).unwrap());
    sig.signature = bytes.as_ref();
    let nsec = SignedNsec3 {
        chain: &[],
        rrset: &rrset,
        signature: &sig,
    };
    let proof = OptOutDelegationProof {
        delegation: &delegation,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: nsec,
    };
    assert_eq!(
        proof.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Ok(())
    );
    let mut no_opt = rrset.clone();
    if let RData::Unknown { data, .. } = &mut no_opt[0].rdata {
        data[1] = 0;
    }
    let mut no_opt_sig = sig.clone();
    let no_opt_bytes = pair.sign(&no_opt_sig.signed_data(&owner, Class::In, &no_opt).unwrap());
    no_opt_sig.signature = no_opt_bytes.as_ref();
    let no_opt_nsec = SignedNsec3 {
        rrset: &no_opt,
        signature: &no_opt_sig,
        ..nsec
    };
    let invalid = OptOutDelegationProof {
        delegation: &delegation,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: no_opt_nsec,
    };
    assert_eq!(
        invalid.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Err(OptOutError::InvalidInput)
    );
    let wrong = Name::from_ascii("other.example").unwrap();
    let invalid = OptOutDelegationProof {
        delegation: &wrong,
        ..proof
    };
    assert_eq!(
        invalid.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Err(OptOutError::InvalidInput)
    );
    let mut forged = rrset.clone();
    if let RData::Unknown { data, .. } = &mut forged[0].rdata {
        data[6] = 0xb0;
    }
    let forged_nsec = SignedNsec3 {
        rrset: &forged,
        ..nsec
    };
    let invalid = OptOutDelegationProof {
        delegation: &delegation,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: forged_nsec,
    };
    assert!(matches!(
        invalid.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Err(OptOutError::Authentication(_))
    ));
    let mut narrow = rrset.clone();
    if let RData::Unknown { data, .. } = &mut narrow[0].rdata {
        data[6] = 0x70;
    }
    let mut narrow_sig = sig.clone();
    let narrow_bytes = pair.sign(&narrow_sig.signed_data(&owner, Class::In, &narrow).unwrap());
    narrow_sig.signature = narrow_bytes.as_ref();
    let narrow_nsec = SignedNsec3 {
        rrset: &narrow,
        signature: &narrow_sig,
        ..nsec
    };
    let invalid = OptOutDelegationProof {
        delegation: &delegation,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: narrow_nsec,
    };
    assert_eq!(
        invalid.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Err(OptOutError::NotCovered)
    );
}
