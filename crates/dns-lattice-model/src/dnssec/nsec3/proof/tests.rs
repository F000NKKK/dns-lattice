use super::*;
use crate::dnssec::{crypto::RingVerifier, nsec3::hash::RingSha1};
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn authenticates_exact_nodata_and_rejects_forgery_and_wrong_query() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let mut wire_key = vec![1, 1, 3, 15];
    wire_key.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&wire_key).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let owner = Name::from_ascii("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example").unwrap();
    let mut data = vec![1, 0, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20];
    data.extend_from_slice(&[1; 20]);
    data.extend_from_slice(&[0, 1, 0x40]);
    let rrset = [ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(50),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown { rtype: 50, data },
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
    let signed = pair.sign(&sig.signed_data(&owner, Class::In, &rrset).unwrap());
    sig.signature = signed.as_ref();
    let proof = Nsec3NodataProof {
        chain: &[],
        query_name: &zone,
        query_type: RecordType::Aaaa,
        rrset: &rrset,
        signature: &sig,
    };
    assert_eq!(
        proof.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &RingSha1,
            12,
            10
        ),
        Ok(())
    );
    assert_eq!(
        proof.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &RingSha1,
            11,
            10
        ),
        Err(Nsec3NodataError::Hash(Nsec3HashError::IterationLimit))
    );
    let existing = Nsec3NodataProof {
        query_type: RecordType::A,
        ..proof
    };
    assert_eq!(
        existing.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &RingSha1,
            12,
            10
        ),
        Err(Nsec3NodataError::TypeOrDelegationExists)
    );
    let wrong_name = Name::from_ascii("other.example").unwrap();
    let wrong = Nsec3NodataProof {
        query_name: &wrong_name,
        ..proof
    };
    assert_eq!(
        wrong.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &RingSha1,
            12,
            10
        ),
        Err(Nsec3NodataError::NameMismatch)
    );
    let mut changed = rrset.clone();
    if let RData::Unknown { data, .. } = &mut changed[0].rdata {
        *data.last_mut().unwrap() = 0x20;
    }
    let forged = Nsec3NodataProof {
        rrset: &changed,
        ..proof
    };
    assert!(matches!(
        forged.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &RingSha1,
            12,
            10
        ),
        Err(Nsec3NodataError::Authentication(_))
    ));
}
