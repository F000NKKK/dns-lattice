use super::*;
use crate::Header;
use crate::dnssec::{crypto::RingVerifier, nsec3::hash::RingSha1};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn rrsig_record(owner: &Name, sig: &Rrsig<'_>, ttl: u32) -> ResourceRecord {
    let mut data = Vec::new();
    data.extend_from_slice(&sig.type_covered.to_be_bytes());
    data.extend_from_slice(&[sig.algorithm, sig.labels]);
    data.extend_from_slice(&sig.original_ttl.to_be_bytes());
    data.extend_from_slice(&sig.expiration.to_be_bytes());
    data.extend_from_slice(&sig.inception.to_be_bytes());
    data.extend_from_slice(&sig.key_tag.to_be_bytes());
    crate::message::encode_name(&sig.signer, &mut data).unwrap();
    data.extend_from_slice(sig.signature);
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(46),
        class: Class::In,
        ttl,
        rdata: RData::Unknown { rtype: 46, data },
    }
}

#[test]
fn authenticates_wire_nodata_soa_and_all_cache_bounds() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&key_wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let hashed = Name::from_ascii("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example").unwrap();
    let mut data = vec![1, 0, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20];
    data.extend_from_slice(&[1; 20]);
    data.extend_from_slice(&[0, 1, 0x62]);
    let nsec = ResourceRecord {
        name: hashed.clone(),
        rtype: RecordType::Other(50),
        class: Class::In,
        ttl: 25,
        rdata: RData::Unknown { rtype: 50, data },
    };
    let soa = ResourceRecord {
        name: zone.clone(),
        rtype: RecordType::Soa,
        class: Class::In,
        ttl: 60,
        rdata: RData::Soa {
            mname: zone.clone(),
            rname: zone.clone(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 12,
        },
    };
    let base = Rrsig {
        type_covered: 50,
        algorithm: 15,
        labels: 2,
        original_ttl: 100,
        expiration: 40,
        inception: 10,
        key_tag: key.key_tag().unwrap(),
        signer: zone.clone(),
        signature: &[],
    };
    let mut nsec_sig = base.clone();
    let nsec_bytes = pair.sign(
        &nsec_sig
            .signed_data(&hashed, Class::In, std::slice::from_ref(&nsec))
            .unwrap(),
    );
    nsec_sig.signature = nsec_bytes.as_ref();
    let mut soa_sig = Rrsig {
        type_covered: 6,
        labels: 1,
        ..base
    };
    let soa_bytes = pair.sign(
        &soa_sig
            .signed_data(&zone, Class::In, std::slice::from_ref(&soa))
            .unwrap(),
    );
    soa_sig.signature = soa_bytes.as_ref();
    let nsec_rr = [nsec.clone()];
    let soa_rr = [soa.clone()];
    let proof = Nsec3NodataResponseProof {
        chain: &[],
        chain_signature_ttls: &[],
        nsec3_rrset: &nsec_rr,
        nsec3_signature: &nsec_sig,
        soa_rrset: &soa_rr,
        soa_signature: &soa_sig,
    };
    let question = Question {
        name: zone.clone(),
        qtype: RecordType::Aaaa,
        qclass: Class::In,
    };
    let message = Message {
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
            rcode: Rcode::NoError,
        },
        questions: vec![question.clone()],
        answers: vec![],
        authorities: vec![
            nsec,
            rrsig_record(&hashed, &nsec_sig, 20),
            soa,
            rrsig_record(&zone, &soa_sig, 15),
        ],
        additionals: vec![],
    };
    let wire = Message::decode(&message.encode().unwrap()).unwrap();
    let verify = |msg: &Message| {
        proof.verify(
            msg,
            &question,
            &zone,
            &key,
            Class::In,
            &[],
            &RingVerifier,
            &RingSha1,
            12,
            10,
        )
    };
    assert_eq!(verify(&wire), Ok(12));
    let mut altered = wire.clone();
    altered.authorities[1].ttl = 5;
    assert_eq!(verify(&altered), Ok(5));
    altered = wire.clone();
    altered.authorities.remove(3);
    assert_eq!(
        verify(&altered),
        Err(Nsec3NodataResponseError::InvalidResponse)
    );
    altered = wire.clone();
    altered.header.rcode = Rcode::NxDomain;
    assert_eq!(
        verify(&altered),
        Err(Nsec3NodataResponseError::InvalidResponse)
    );
    altered = wire.clone();
    altered.authorities.push(altered.authorities[2].clone());
    assert_eq!(
        verify(&altered),
        Err(Nsec3NodataResponseError::InvalidResponse)
    );
}
