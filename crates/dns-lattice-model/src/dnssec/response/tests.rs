use super::*;
use crate::dnssec::crypto::RingVerifier;
use crate::{Header, RData, RecordType};
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn verifies_a_wire_response_and_rejects_mismatches_and_forgery() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&key_wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let owner = Name::from_ascii("www.example").unwrap();
    let question = Question {
        name: owner.clone(),
        qtype: RecordType::A,
        qclass: Class::In,
    };
    let answer = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 30,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let mut sig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 2,
        original_ttl: 100,
        expiration: 20,
        inception: 10,
        key_tag: key.key_tag().unwrap(),
        signer: zone.clone(),
        signature: &[],
    };
    let signature = pair.sign(
        &sig.signed_data(&owner, Class::In, std::slice::from_ref(&answer))
            .unwrap(),
    );
    sig.signature = signature.as_ref();
    let mut data = Vec::new();
    data.extend_from_slice(&sig.type_covered.to_be_bytes());
    data.extend_from_slice(&[sig.algorithm, sig.labels]);
    data.extend_from_slice(&sig.original_ttl.to_be_bytes());
    data.extend_from_slice(&sig.expiration.to_be_bytes());
    data.extend_from_slice(&sig.inception.to_be_bytes());
    data.extend_from_slice(&sig.key_tag.to_be_bytes());
    crate::message::encode_name(&zone, &mut data).unwrap();
    data.extend_from_slice(sig.signature);
    let signature_record = ResourceRecord {
        name: owner,
        rtype: RecordType::Other(46),
        class: Class::In,
        ttl: 20,
        rdata: RData::Unknown { rtype: 46, data },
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
        answers: vec![answer, signature_record],
        authorities: vec![],
        additionals: vec![],
    };
    let wire = Message::decode(&message.encode().unwrap()).unwrap();
    let verify = |msg: &Message| {
        verify_direct_positive(
            msg,
            &question,
            &zone,
            &key,
            Class::In,
            &[],
            &[],
            &RingVerifier,
            10,
        )
    };
    assert_eq!(verify(&wire), Ok(10));
    assert_eq!(
        verify_direct_positive_with_chain_ttl(
            &wire,
            &question,
            &zone,
            &key,
            Class::In,
            &[],
            &[],
            &[],
            &RingVerifier,
            10
        ),
        Ok(10)
    );
    assert_eq!(
        verify_direct_positive_with_chain_ttl(
            &wire,
            &question,
            &zone,
            &key,
            Class::In,
            &[],
            &[DelegationSignatureTtls { ds: 1, dnskey: 1 }],
            &[],
            &RingVerifier,
            10
        ),
        Err(PositiveResponseError::ChainTtl(
            ChainTtlError::SignatureCount
        ))
    );
    let mut invalid = wire.clone();
    invalid.header.truncated = true;
    assert_eq!(
        verify(&invalid),
        Err(PositiveResponseError::InvalidResponse)
    );
    invalid = wire.clone();
    invalid.answers[0].rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2));
    assert!(matches!(
        verify(&invalid),
        Err(PositiveResponseError::Authentication(_))
    ));
    invalid = wire.clone();
    invalid.answers.pop();
    assert_eq!(verify(&invalid), Err(PositiveResponseError::NoSignature));
    invalid = wire.clone();
    invalid.questions[0].qtype = RecordType::Aaaa;
    assert_eq!(
        verify(&invalid),
        Err(PositiveResponseError::InvalidResponse)
    );
    invalid = wire.clone();
    invalid.answers[1].ttl = 2;
    assert_eq!(verify(&invalid), Ok(2));
}
