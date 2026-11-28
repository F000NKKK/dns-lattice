use super::*;
use crate::dnssec::crypto::RingVerifier;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn verifies_real_sha1_hashes_and_signed_self_loop() {
    use crate::dnssec::nsec3::hash::RingSha1;
    let pair = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).unwrap();
    let mut wire = vec![1, 1, 3, 15];
    wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let missing = Name::from_ascii("absent.example").unwrap();
    let owner = Name::from_ascii("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example").unwrap();
    let mut data = vec![1, 0, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20];
    data.extend_from_slice(&[
        0x06, 0x53, 0x68, 0xab, 0xee, 0xd7, 0xec, 0x6e, 0x9f, 0xeb, 0xa9, 0x6b, 0x8c, 0x8b, 0xc3,
        0xe8, 0xb7, 0x91, 0xf7, 0x16,
    ]);
    data.extend_from_slice(&[0, 1, 0x22]);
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
    let signature = pair.sign(&sig.signed_data(&owner, Class::In, &rrset).unwrap());
    sig.signature = signature.as_ref();
    let nsec = SignedNsec3 {
        chain: &[],
        rrset: &rrset,
        signature: &sig,
    };
    let proof = Nsec3NxdomainProof {
        query_name: &missing,
        closest_encloser: &zone,
        encloser: nsec,
        next_closer: nsec,
        wildcard: nsec,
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
        Err(Nsec3NxdomainError::Hash(Nsec3HashError::IterationLimit))
    );
}

struct TestHasher;
impl Nsec3Hasher for TestHasher {
    fn algorithm(&self) -> u8 {
        222
    }
    fn digest(&self, input: &[u8], _: &[u8]) -> Vec<u8> {
        vec![match input.get(1) {
            Some(b'a') => 0x40,
            Some(b'*') => 0x60,
            Some(b'm') => 0x80,
            _ => 0xf0,
        }]
    }
}

#[test]
fn checks_signed_closest_encloser_and_both_intervals() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let mut wire = vec![1, 1, 3, 15];
    wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let owner = Name::from_ascii("80.example").unwrap();
    let closest = Name::from_ascii("a.example").unwrap();
    let missing = Name::from_ascii("m.a.example").unwrap();
    let rrset = [ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(50),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown {
            rtype: 50,
            data: vec![222, 0, 0, 0, 0, 1, 0xa0],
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
    let signed = pair.sign(&sig.signed_data(&owner, Class::In, &rrset).unwrap());
    sig.signature = signed.as_ref();
    let nsec = SignedNsec3 {
        chain: &[],
        rrset: &rrset,
        signature: &sig,
    };
    let proof = Nsec3NxdomainProof {
        query_name: &missing,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: nsec,
        wildcard: nsec,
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
    let wrong = Name::from_ascii("other.example").unwrap();
    let invalid = Nsec3NxdomainProof {
        query_name: &wrong,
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
        Err(Nsec3NxdomainError::InvalidInput)
    );
    let mut altered = rrset.clone();
    if let RData::Unknown { data, .. } = &mut altered[0].rdata {
        data[6] = 0xb0;
    }
    let forged = SignedNsec3 {
        rrset: &altered,
        ..nsec
    };
    let invalid = Nsec3NxdomainProof {
        query_name: &missing,
        closest_encloser: &closest,
        encloser: forged,
        next_closer: nsec,
        wildcard: nsec,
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
        Err(Nsec3NxdomainError::Authentication(_))
    ));
    let mut narrow = rrset.clone();
    if let RData::Unknown { data, .. } = &mut narrow[0].rdata {
        data[6] = 0x70;
    }
    let mut narrow_sig = sig.clone();
    let narrow_signed = pair.sign(&narrow_sig.signed_data(&owner, Class::In, &narrow).unwrap());
    narrow_sig.signature = narrow_signed.as_ref();
    let narrow_nsec = SignedNsec3 {
        rrset: &narrow,
        signature: &narrow_sig,
        ..nsec
    };
    let missing_next = Nsec3NxdomainProof {
        query_name: &missing,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: narrow_nsec,
        wildcard: nsec,
    };
    assert_eq!(
        missing_next.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Err(Nsec3NxdomainError::NotCovered)
    );
    let mut opt_out = rrset.clone();
    if let RData::Unknown { data, .. } = &mut opt_out[0].rdata {
        data[1] = 1;
    }
    let opt = SignedNsec3 {
        rrset: &opt_out,
        ..nsec
    };
    let opt_proof = Nsec3NxdomainProof {
        query_name: &missing,
        closest_encloser: &closest,
        encloser: nsec,
        next_closer: opt,
        wildcard: nsec,
    };
    assert_eq!(
        opt_proof.verify(
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &TestHasher,
            0,
            10
        ),
        Err(Nsec3NxdomainError::InvalidInput)
    );
}
