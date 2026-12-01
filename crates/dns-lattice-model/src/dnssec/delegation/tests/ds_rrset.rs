use super::*;

#[test]
fn signed_ds_requires_parent_key_time_owner_and_unchanged_records() {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let mut wire = vec![1, 1, 3, 15];
    wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&wire).unwrap();
    let parent = Name::from_ascii("example.com").unwrap();
    let child = Name::from_ascii("child.example.com").unwrap();
    let mut ds = ResourceRecord {
        name: child.clone(),
        rtype: RecordType::Other(43),
        class: Class::In,
        ttl: 100,
        rdata: RData::Unknown {
            rtype: 43,
            data: vec![0, 1, 15, 2, 42],
        },
    };
    let mut sig = Rrsig {
        type_covered: 43,
        algorithm: 15,
        labels: 3,
        original_ttl: 100,
        expiration: 20,
        inception: 10,
        key_tag: key.key_tag().unwrap(),
        signer: parent.clone(),
        signature: &[],
    };
    let data = sig
        .signed_data(&child, Class::In, std::slice::from_ref(&ds))
        .unwrap();
    let signed = pair.sign(&data);
    sig.signature = signed.as_ref();
    assert_eq!(
        verify_ds_rrset(
            &RingVerifier,
            &parent,
            &key,
            &child,
            std::slice::from_ref(&ds),
            &sig,
            10
        ),
        Ok(())
    );
    assert_eq!(
        verify_ds_rrset(
            &RingVerifier,
            &parent,
            &key,
            &child,
            std::slice::from_ref(&ds),
            &sig,
            21
        ),
        Err(DsAuthenticationError::Signature(
            SignatureError::OutsideValidityPeriod
        ))
    );
    assert_eq!(
        verify_ds_rrset(
            &RingVerifier,
            &parent,
            &key,
            &parent,
            std::slice::from_ref(&ds),
            &sig,
            10
        ),
        Err(DsAuthenticationError::InvalidDelegation)
    );
    let mut wrong = sig.clone();
    wrong.signer = child.clone();
    assert_eq!(
        verify_ds_rrset(
            &RingVerifier,
            &parent,
            &key,
            &child,
            std::slice::from_ref(&ds),
            &wrong,
            10
        ),
        Err(DsAuthenticationError::WrongSigner)
    );
    wrong = sig.clone();
    wrong.labels -= 1;
    assert_eq!(
        verify_ds_rrset(
            &RingVerifier,
            &parent,
            &key,
            &child,
            std::slice::from_ref(&ds),
            &wrong,
            10
        ),
        Err(DsAuthenticationError::InvalidRrset)
    );
    if let RData::Unknown { data, .. } = &mut ds.rdata {
        data.push(1);
    }
    assert_eq!(
        verify_ds_rrset(&RingVerifier, &parent, &key, &child, &[ds], &sig, 10),
        Err(DsAuthenticationError::Signature(SignatureError::Crypto(
            CryptoError::InvalidSignature
        )))
    );
}
