use super::*;

#[test]
fn dnskey_parses_and_calculates_even_and_odd_length_tags() {
    let key = Dnskey::parse(&[1, 1, 3, 8, 1, 2]).unwrap();
    assert_eq!((key.flags(), key.protocol(), key.algorithm()), (257, 3, 8));
    assert_eq!(key.public_key(), [1, 2]);
    assert_eq!(key.key_tag(), Some(0x050b));
    assert_eq!(
        Dnskey::parse(&[1, 1, 3, 8, 1]).unwrap().key_tag(),
        Some(0x0509)
    );
    assert!(Dnskey::parse(&[1, 1, 3]).is_none());
}

#[test]
fn rfc_4034_ds_example_key_tag() {
    // RFC 4034 section 5.4, DNSKEY RDATA in wire form.
    let mut wire = vec![1, 0, 3, 5];
    wire.extend_from_slice(&[
        1, 3, 158, 138, 36, 116, 24, 227, 24, 144, 59, 33, 90, 132, 138, 207, 213, 243, 127, 2,
        107, 212, 6, 45, 178, 108, 119, 76, 105, 9, 104, 213, 213, 109, 248, 191, 218, 145, 230,
        243, 109, 154, 39, 152, 136, 244, 19, 51, 53, 124, 94, 96, 41, 153, 13, 16, 253, 245, 102,
        48, 98, 165, 18, 118, 51, 38, 152, 10, 97, 93, 219, 241, 122, 5, 221, 252, 206, 126, 95,
        179, 171, 204, 160, 90, 49, 176, 149, 116, 82, 212, 82, 30, 131, 135, 7, 137, 6, 49, 21,
        191, 151, 246, 195, 8, 204, 245, 124, 220, 156, 231, 254, 16, 246, 237, 27, 208, 204, 6,
        96, 3, 140, 80, 220, 219, 15, 235, 150, 60, 47, 23,
    ]);
    assert_eq!(Dnskey::parse(&wire).unwrap().key_tag(), Some(60485));
    #[cfg(feature = "dnssec-sha2")]
    {
        let key = Dnskey::parse(&wire).unwrap();
        let expected = [
            0xd4, 0xb7, 0xd5, 0x20, 0xe7, 0xbb, 0x5f, 0x0f, 0x67, 0x67, 0x4a, 0x0c, 0xce, 0xb1,
            0xe3, 0xe0, 0x61, 0x4b, 0x93, 0xc4, 0xf9, 0xe9, 0x9b, 0x83, 0x83, 0xf6, 0xa1, 0xe4,
            0x46, 0x9d, 0xa5, 0x0a,
        ];
        let owner = Name::from_ascii("DsKey.Example.COM").unwrap();
        assert_eq!(crypto::Sha256Digest.digest(&owner, &key), expected);
        let ds = Ds {
            key_tag: 60485,
            algorithm: 5,
            digest_type: 2,
            digest: &expected,
        };
        assert!(ds.matches_dnskey(&crypto::Sha256Digest, &owner, &key));
        assert!(!ds.matches_dnskey(&crypto::Sha256Digest, &Name::root(), &key));
        assert!(!Ds { key_tag: 1, ..ds }.matches_dnskey(&crypto::Sha256Digest, &owner, &key));
        assert!(!Ds { algorithm: 8, ..ds }.matches_dnskey(&crypto::Sha256Digest, &owner, &key));
        assert!(
            !Ds {
                digest_type: 1,
                ..ds
            }
            .matches_dnskey(&crypto::Sha256Digest, &owner, &key)
        );
        assert!(
            !Ds {
                digest: &expected[..31],
                ..ds
            }
            .matches_dnskey(&crypto::Sha256Digest, &owner, &key)
        );
    }
}

#[test]
fn legacy_key_tag_requires_three_key_octets() {
    assert_eq!(
        Dnskey::parse(&[1, 0, 3, 1, 8, 9, 10]).unwrap().key_tag(),
        Some(0x0809)
    );
    assert_eq!(Dnskey::parse(&[1, 0, 3, 1, 8, 9]).unwrap().key_tag(), None);
}

#[test]
fn ds_parses_without_claiming_digest_validity() {
    let ds = Ds::parse(&[0x12, 0x34, 8, 2, 0xaa, 0xbb]).unwrap();
    assert_eq!((ds.key_tag, ds.algorithm, ds.digest_type), (0x1234, 8, 2));
    assert_eq!(ds.digest, [0xaa, 0xbb]);
    assert!(Ds::parse(&[0, 1, 8]).is_none());
    assert!(Ds::parse(&vec![0; 65536]).is_none());
    assert!(Dnskey::parse(&vec![0; 65536]).is_none());
}

#[test]
fn ds_accepts_a_custom_digest_backend_without_features() {
    struct External;
    impl DsDigest for External {
        fn digest_type(&self) -> u8 {
            222
        }
        fn digest(&self, _owner: &Name, _key: &Dnskey<'_>) -> Vec<u8> {
            vec![1, 2, 3]
        }
    }
    let key = Dnskey::parse(&[1, 0, 3, 8, 4]).unwrap();
    let ds = Ds {
        key_tag: key.key_tag().unwrap(),
        algorithm: 8,
        digest_type: 222,
        digest: &[1, 2, 3],
    };
    let backend: &dyn DsDigest = &External;
    assert!(ds.matches_dnskey(backend, &Name::root(), &key));
}

#[cfg(all(feature = "dnssec-ring", feature = "dnssec-sha2"))]
#[test]
fn authenticated_ds_requires_matching_key_and_current_dnskey_rrsig() {
    use crate::RecordType;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let pair = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
    let mut wire = vec![1, 1, 3, 15];
    wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&wire).unwrap();
    let zone = Name::from_ascii("example.com").unwrap();
    let digest = crypto::Sha256Digest.digest(&zone, &key);
    let ds = Ds {
        key_tag: key.key_tag().unwrap(),
        algorithm: 15,
        digest_type: 2,
        digest: &digest,
    };
    let rr = ResourceRecord {
        name: zone.clone(),
        rtype: RecordType::Other(48),
        class: Class::In,
        ttl: 100,
        rdata: RData::Unknown {
            rtype: 48,
            data: wire.clone(),
        },
    };
    let mut sig = Rrsig {
        type_covered: 48,
        algorithm: 15,
        labels: 2,
        original_ttl: 100,
        expiration: 20,
        inception: 10,
        key_tag: key.key_tag().unwrap(),
        signer: zone.clone(),
        signature: &[],
    };
    let data = sig
        .signed_data(&zone, Class::In, std::slice::from_ref(&rr))
        .unwrap();
    let signed = pair.sign(&data);
    sig.signature = signed.as_ref();
    let check = |anchor: &Ds<'_>, records: &[ResourceRecord], now| {
        anchor.verify_dnskey_rrset(
            &crypto::Sha256Digest,
            &crypto::RingVerifier,
            &zone,
            records,
            &sig,
            now,
        )
    };
    assert_eq!(check(&ds, std::slice::from_ref(&rr), 10), Ok(()));
    assert_eq!(
        check(&ds, std::slice::from_ref(&rr), 21),
        Err(DnskeyAuthenticationError::Signature(
            SignatureError::OutsideValidityPeriod
        ))
    );
    assert_eq!(
        check(
            &Ds {
                digest_type: 4,
                ..ds
            },
            std::slice::from_ref(&rr),
            10
        ),
        Err(DnskeyAuthenticationError::UnsupportedDigest)
    );
    assert_eq!(
        check(
            &Ds {
                digest: &[0; 32],
                ..ds
            },
            std::slice::from_ref(&rr),
            10
        ),
        Err(DnskeyAuthenticationError::NoMatchingKey)
    );
    let mut added = rr.clone();
    if let RData::Unknown { data, .. } = &mut added.rdata {
        data.push(0);
    }
    assert_eq!(
        check(&ds, &[rr, added], 10),
        Err(DnskeyAuthenticationError::Signature(
            SignatureError::Crypto(CryptoError::InvalidSignature)
        ))
    );
}
