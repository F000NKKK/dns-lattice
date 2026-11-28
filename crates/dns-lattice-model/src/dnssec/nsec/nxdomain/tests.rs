use super::*;
use crate::dnssec::{Rrsig, crypto::RingVerifier};
use crate::{RData, RecordType, ResourceRecord};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn make_proof<'a>(
    closest: NodataProof<'a>,
    nsec: NodataProof<'a>,
    missing: &'a Name,
) -> EncloserNxdomainProof<'a> {
    EncloserNxdomainProof {
        query_name: missing,
        closest_encloser: closest,
        next_closer: nsec,
        wildcard: nsec,
    }
}

#[test]
fn authenticates_nested_encloser_and_rejects_invalid_evidence() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&key_wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let encloser = Name::from_ascii("a.example").unwrap();
    let missing = Name::from_ascii("m.a.example").unwrap();
    let next = Name::from_ascii("z.example").unwrap();
    let mut data = Vec::new();
    crate::message::encode_name(&next, &mut data).unwrap();
    data.extend_from_slice(&[0, 6, 0x22, 0, 0, 0, 0, 3]);
    let records = [ResourceRecord {
        name: encloser.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown { rtype: 47, data },
    }];
    let mut sig = Rrsig {
        type_covered: 47,
        algorithm: 15,
        labels: 2,
        original_ttl: 30,
        expiration: 20,
        inception: 10,
        key_tag: key.key_tag().unwrap(),
        signer: zone.clone(),
        signature: &[],
    };
    let signed = pair.sign(&sig.signed_data(&encloser, Class::In, &records).unwrap());
    sig.signature = signed.as_ref();
    let nsec = NodataProof {
        chain: &[],
        query_name: &encloser,
        query_type: RecordType::Other(47),
        nsec_rrset: &records,
        signature: &sig,
    };
    assert_eq!(
        make_proof(nsec, nsec, &missing).verify(&zone, &key, Class::In, &[], &RingVerifier, 10),
        Ok(())
    );
    let outside = Name::from_ascii("else.example").unwrap();
    let outside_proof = EncloserNxdomainProof {
        query_name: &outside,
        closest_encloser: nsec,
        next_closer: nsec,
        wildcard: nsec,
    };
    assert_eq!(
        outside_proof.verify(&zone, &key, Class::In, &[], &RingVerifier, 10),
        Err(EncloserNxdomainError::Denial(
            ApexNxdomainError::InvalidInput
        ))
    );

    for (offset, mask, set) in [(2, 1, true), (6, 2, false)] {
        let mut changed = records.clone();
        if let RData::Unknown { data, .. } = &mut changed[0].rdata {
            let index = data.len() - offset;
            if set {
                data[index] |= mask;
            } else {
                data[index] &= !mask;
            }
        }
        let altered = NodataProof {
            nsec_rrset: &changed,
            ..nsec
        };
        assert!(matches!(
            make_proof(altered, nsec, &missing).verify(
                &zone,
                &key,
                Class::In,
                &[],
                &RingVerifier,
                10
            ),
            Err(EncloserNxdomainError::Authentication(_))
        ));
        let mut altered_sig = sig.clone();
        let altered_signed = pair.sign(
            &altered_sig
                .signed_data(&encloser, Class::In, &changed)
                .unwrap(),
        );
        altered_sig.signature = altered_signed.as_ref();
        let valid_altered = NodataProof {
            nsec_rrset: &changed,
            signature: &altered_sig,
            ..nsec
        };
        assert_eq!(
            make_proof(valid_altered, nsec, &missing).verify(
                &zone,
                &key,
                Class::In,
                &[],
                &RingVerifier,
                10
            ),
            Err(EncloserNxdomainError::InvalidEncloser)
        );
    }
}
