use super::*;

#[test]
fn rrsig_parses_fields_and_preserves_signature() {
    let data = [
        0, 1, 8, 2, 0, 0, 14, 16, 0, 0, 0, 9, 0, 0, 0, 4, 0x12, 0x34, 3, b'W', b'W', b'W', 7, b'e',
        b'x', b'a', b'm', b'p', b'l', b'e', 0, 0xaa, 0xbb,
    ];
    let sig = Rrsig::parse(&data).unwrap();
    assert_eq!(
        (
            sig.type_covered,
            sig.algorithm,
            sig.labels,
            sig.original_ttl
        ),
        (1, 8, 2, 3600)
    );
    assert_eq!((sig.expiration, sig.inception, sig.key_tag), (9, 4, 0x1234));
    assert_eq!(sig.signer, Name::from_ascii("www.example").unwrap());
    assert_eq!(sig.signature, [0xaa, 0xbb]);
}

#[test]
fn rrsig_rejects_bad_names_and_truncated_headers() {
    assert!(Rrsig::parse(&[0; 18]).is_none());
    let mut data = vec![0; 18];
    data.extend_from_slice(&[0xc0, 0]);
    assert!(Rrsig::parse(&data).is_none());
    data.truncate(18);
    data.extend_from_slice(&[4, b'a', b'b']);
    assert!(Rrsig::parse(&data).is_none());
    data.truncate(18);
    data.extend_from_slice(&[0]);
    assert!(Rrsig::parse(&data).unwrap().signer.is_root());
    assert!(Rrsig::parse(&vec![0; 65536]).is_none());
}

#[test]
fn rrsig_time_window_handles_boundaries_wrap_and_ambiguity() {
    let mut sig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 0,
        original_ttl: 1,
        expiration: 20,
        inception: 10,
        key_tag: 0,
        signer: Name::root(),
        signature: &[],
    };
    for now in [10, 11, 19, 20] {
        assert!(sig.valid_at(now));
    }
    for now in [9, 21] {
        assert!(!sig.valid_at(now));
    }
    sig.inception = u32::MAX - 2;
    sig.expiration = 2;
    for now in [u32::MAX - 2, u32::MAX, 0, 2] {
        assert!(sig.valid_at(now));
    }
    for now in [u32::MAX - 3, 3] {
        assert!(!sig.valid_at(now));
    }
    sig.inception = 0;
    sig.expiration = 1 << 31;
    assert!(!sig.valid_at(0));
    sig.expiration = 0;
    assert!(sig.valid_at(0));
    assert!(!sig.valid_at(1));
}

#[test]
fn authenticated_ttl_respects_every_limit_and_serial_time() {
    let mut sig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 0,
        original_ttl: 80,
        expiration: 200,
        inception: 100,
        key_tag: 0,
        signer: Name::root(),
        signature: &[],
    };
    assert_eq!(sig.authenticated_ttl(110, 90, &[100, 70]), Some(70));
    assert_eq!(sig.authenticated_ttl(110, 60, &[100]), Some(60));
    assert_eq!(sig.authenticated_ttl(110, 100, &[100]), Some(80));
    assert_eq!(sig.authenticated_ttl(190, 100, &[100]), Some(10));
    assert_eq!(sig.authenticated_ttl(200, 100, &[100]), Some(0));
    assert_eq!(sig.authenticated_ttl(201, 100, &[100]), None);
    assert_eq!(sig.authenticated_ttl(110, 100, &[]), None);
    sig.inception = u32::MAX - 2;
    sig.expiration = 2;
    assert_eq!(sig.authenticated_ttl(u32::MAX, 100, &[100]), Some(3));
    assert_eq!(sig.authenticated_ttl(0, 100, &[0]), Some(0));
    assert_eq!(sig.authenticated_ttl(3, 100, &[100]), None);
}

#[test]
fn signed_data_sorts_deduplicates_and_reconstructs_wildcard() {
    use crate::RecordType;
    use std::net::Ipv4Addr;
    let owner = Name::from_ascii("WWW.Example.COM").unwrap();
    let sig = Rrsig {
        type_covered: 1,
        algorithm: 8,
        labels: 2,
        original_ttl: 300,
        expiration: 8,
        inception: 4,
        key_tag: 42,
        signer: Name::from_ascii("EXAMPLE.com").unwrap(),
        signature: &[],
    };
    let record = |addr| ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 1,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, addr)),
    };
    let data = sig
        .signed_data(&owner, Class::In, &[record(2), record(1), record(2)])
        .unwrap();
    let mut expected = vec![0, 1, 8, 2, 0, 0, 1, 44, 0, 0, 0, 8, 0, 0, 0, 4, 0, 42];
    expected.extend_from_slice(b"\x07example\x03com\0");
    for addr in [1, 2] {
        expected.extend_from_slice(b"\x01*\x07example\x03com\0");
        expected.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, addr]);
    }
    assert_eq!(data, expected);
    assert_eq!(
        sig.signed_data(&owner, Class::In, &[]),
        Err(CanonicalError::EmptySet)
    );
    assert_eq!(
        sig.signed_data(&owner, Class::Ch, &[record(1)]),
        Err(CanonicalError::InvalidRecord)
    );
    let mut invalid = sig.clone();
    invalid.labels = 4;
    assert_eq!(
        invalid.signed_data(&owner, Class::In, &[record(1)]),
        Err(CanonicalError::InvalidLabels)
    );
}

#[test]
fn signed_data_canonicalizes_names_and_rejects_unknown_type() {
    use crate::RecordType;
    let owner = Name::from_ascii("Example.COM").unwrap();
    let mut sig = Rrsig {
        type_covered: 5,
        algorithm: 8,
        labels: 2,
        original_ttl: 1,
        expiration: 2,
        inception: 1,
        key_tag: 3,
        signer: owner.clone(),
        signature: &[],
    };
    let cname = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Cname,
        class: Class::In,
        ttl: 5,
        rdata: RData::Cname(Name::from_ascii("Alias.Example").unwrap()),
    };
    assert!(
        sig.signed_data(&owner, Class::In, &[cname])
            .unwrap()
            .ends_with(b"\x05alias\x07example\0")
    );
    sig.type_covered = 47;
    let unknown = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 5,
        rdata: RData::Unknown {
            rtype: 47,
            data: vec![0],
        },
    };
    assert_eq!(
        sig.signed_data(&owner, Class::In, &[unknown]),
        Err(CanonicalError::InvalidRecord)
    );
    let raw = vec![
        1, b'Z', 7, b'E', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0x40,
    ];
    let nsec = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 5,
        rdata: RData::Unknown {
            rtype: 47,
            data: raw.clone(),
        },
    };
    assert!(
        sig.signed_data(&owner, Class::In, &[nsec])
            .unwrap()
            .ends_with(&raw)
    );
    sig.type_covered = 99;
    let unknown = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(99),
        class: Class::In,
        ttl: 5,
        rdata: RData::Unknown {
            rtype: 99,
            data: vec![0],
        },
    };
    assert_eq!(
        sig.signed_data(&owner, Class::In, &[unknown]),
        Err(CanonicalError::UnsupportedType)
    );
}

#[test]
fn signed_data_canonicalizes_svcb_target_name() {
    use crate::{RecordType, SvcParam, SvcbRdata};
    let owner = Name::from_ascii("example.com").unwrap();
    let sig = Rrsig {
        type_covered: 65,
        algorithm: 8,
        labels: 2,
        original_ttl: 5,
        expiration: 2,
        inception: 1,
        key_tag: 3,
        signer: owner.clone(),
        signature: &[],
    };
    let rdata = SvcbRdata::new(
        1,
        Name::from_ascii("SVC.Example.COM").unwrap(),
        vec![
            SvcParam::new(1, b"\x02H2".to_vec()),
            SvcParam::new(65535, vec![0xDE, 0xAD]),
        ],
    );
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Https,
        class: Class::In,
        ttl: 5,
        rdata: RData::Https(rdata),
    };
    // priority, lowercased TargetName, then verbatim SvcParam octets.
    let expected = [
        0x00, 0x01, 0x03, b's', b'v', b'c', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03,
        b'c', b'o', b'm', 0x00, //
        0x00, 0x01, 0x00, 0x03, 0x02, b'H', b'2', //
        0xFF, 0xFF, 0x00, 0x02, 0xDE, 0xAD,
    ];
    assert!(
        sig.signed_data(&owner, Class::In, &[rr])
            .unwrap()
            .ends_with(&expected)
    );
}

#[test]
fn signature_verifier_can_be_supplied_as_a_trait_object() {
    use crate::RecordType;
    struct External;
    impl SignatureVerifier for External {
        fn verify(
            &self,
            algorithm: u8,
            key: &[u8],
            data: &[u8],
            sig: &[u8],
        ) -> Result<(), CryptoError> {
            assert_eq!((algorithm, key, sig), (222, &[7, 8][..], &[9][..]));
            assert!(!data.is_empty());
            Ok(())
        }
    }
    let key_wire = [1, 0, 3, 222, 7, 8];
    let key = Dnskey::parse(&key_wire).unwrap();
    let owner = Name::from_ascii("example.com").unwrap();
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 1,
        rdata: RData::A(std::net::Ipv4Addr::LOCALHOST),
    };
    let sig = Rrsig {
        type_covered: 1,
        algorithm: 222,
        labels: 2,
        original_ttl: 1,
        expiration: 2,
        inception: 1,
        key_tag: key.key_tag().unwrap(),
        signer: owner.clone(),
        signature: &[9],
    };
    let verifier: &dyn SignatureVerifier = &External;
    assert_eq!(
        sig.verify_at(verifier, &owner, &key, &owner, Class::In, &[rr], 1),
        Ok(())
    );
}

#[cfg(feature = "dnssec-ring")]
#[test]
fn verifies_ed25519_rrset_and_rejects_tampering() {
    use crate::RecordType;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&key_wire).unwrap();
    let owner = Name::from_ascii("www.example.com").unwrap();
    let signer = Name::from_ascii("example.com").unwrap();
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 1,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let mut sig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 3,
        original_ttl: 300,
        expiration: 10,
        inception: 1,
        key_tag: key.key_tag().unwrap(),
        signer: signer.clone(),
        signature: &[],
    };
    let signed = sig
        .signed_data(&owner, Class::In, std::slice::from_ref(&rr))
        .unwrap();
    let signature = pair.sign(&signed);
    sig.signature = signature.as_ref();
    assert_eq!(
        sig.verify(
            &crypto::RingVerifier,
            &signer,
            &key,
            &owner,
            Class::In,
            std::slice::from_ref(&rr)
        ),
        Ok(())
    );
    assert_eq!(
        sig.verify_at(
            &crypto::RingVerifier,
            &signer,
            &key,
            &owner,
            Class::In,
            std::slice::from_ref(&rr),
            10
        ),
        Ok(())
    );
    assert_eq!(
        sig.verify_at(
            &crypto::RingVerifier,
            &signer,
            &key,
            &owner,
            Class::In,
            std::slice::from_ref(&rr),
            11
        ),
        Err(SignatureError::OutsideValidityPeriod)
    );
    let mut tampered = rr.clone();
    tampered.rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(
        sig.verify(
            &crypto::RingVerifier,
            &signer,
            &key,
            &owner,
            Class::In,
            &[tampered]
        ),
        Err(SignatureError::Crypto(CryptoError::InvalidSignature))
    );
    assert_eq!(
        sig.verify(
            &crypto::RingVerifier,
            &owner,
            &key,
            &owner,
            Class::In,
            &[rr]
        ),
        Err(SignatureError::InvalidKey)
    );
}

#[cfg(feature = "dnssec-ring")]
#[test]
fn verifies_rfc_8080_ed25519_mx_example() {
    use crate::RecordType;
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(&[
        151, 77, 150, 162, 45, 34, 75, 192, 26, 219, 145, 80, 145, 71, 125, 68, 204, 217, 28, 154,
        65, 161, 20, 48, 1, 1, 23, 213, 44, 89, 36, 14,
    ]);
    let key = Dnskey::parse(&key_wire).unwrap();
    // RFC 8080 verified erratum 4935 corrects the original signature.
    let signature = [
        160, 191, 100, 172, 155, 167, 239, 23, 193, 56, 133, 156, 24, 120, 187, 153, 168, 57, 254,
        23, 89, 172, 165, 176, 215, 152, 207, 26, 177, 233, 141, 7, 145, 2, 244, 221, 179, 54, 143,
        15, 228, 11, 179, 119, 241, 240, 14, 12, 221, 237, 183, 153, 22, 125, 86, 182, 233, 50,
        120, 48, 114, 186, 141, 2,
    ];
    let owner = Name::from_ascii("example.com").unwrap();
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Mx,
        class: Class::In,
        ttl: 3600,
        rdata: RData::Mx {
            preference: 10,
            exchange: Name::from_ascii("mail.example.com").unwrap(),
        },
    };
    let sig = Rrsig {
        type_covered: 15,
        algorithm: 15,
        labels: 2,
        original_ttl: 3600,
        expiration: 1440021600,
        inception: 1438207200,
        key_tag: 3613,
        signer: owner.clone(),
        signature: &signature,
    };
    assert_eq!(
        sig.verify(
            &crypto::RingVerifier,
            &owner,
            &key,
            &owner,
            Class::In,
            &[rr]
        ),
        Ok(())
    );
}

/// Algorithm 10 (RSA/SHA-512) is supported but has no bundled RFC vector.
/// This signs real DNSSEC canonical signed data with a locally generated
/// RSA key using the offline system OpenSSL and records the signature;
/// it exercises the full `Rrsig::verify` path (key identity, canonical
/// RRset, algorithm dispatch) rather than only raw ring verification.
#[cfg(feature = "dnssec-ring")]
#[test]
fn verifies_algorithm_10_rsa_sha512_over_canonical_signed_data() {
    use crate::RecordType;

    // A minimal RFC 3110 RSA key (1024-bit modulus, exponent 65537). The
    // signature covers exactly the canonical bytes produced by
    // `Rrsig::signed_data` for the RRset below.
    let rsa = &crate::dnssec::test_support::RSA_SHA512_VECTOR;
    let mut key_wire = vec![0x01, 0x01, 0x03, 10];
    key_wire.extend_from_slice(rsa.key);
    let key = Dnskey::parse(&key_wire).unwrap();
    let owner = Name::from_ascii("www.example.net").unwrap();
    let signer = Name::from_ascii("example.net").unwrap();
    let sig = Rrsig {
        type_covered: 1,
        algorithm: 10,
        labels: 3,
        original_ttl: 3600,
        expiration: 2000000000,
        inception: 1000000000,
        key_tag: key.key_tag().unwrap(),
        signer: signer.clone(),
        signature: rsa.signature,
    };
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 3600,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let signed = sig
        .signed_data(&owner, Class::In, std::slice::from_ref(&rr))
        .unwrap();
    assert_eq!(signed, rsa.signed_data, "canonical signed data drifted");
    assert_eq!(
        sig.verify_at(
            &crypto::RingVerifier,
            &signer,
            &key,
            &owner,
            Class::In,
            std::slice::from_ref(&rr),
            1500000000
        ),
        Ok(())
    );
    let mut tampered = rr.clone();
    tampered.rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(
        sig.verify(
            &crypto::RingVerifier,
            &signer,
            &key,
            &owner,
            Class::In,
            &[tampered]
        ),
        Err(SignatureError::Crypto(CryptoError::InvalidSignature))
    );
    // Algorithm 8 must reject a signature produced for algorithm 10 and
    // vice versa: an attacker cannot downgrade the hash.
    assert_eq!(
        crypto::RingVerifier.verify(8, rsa.key, &signed, rsa.signature),
        Err(CryptoError::InvalidSignature)
    );
}

/// RSA/SHA-1 algorithms 5 (RSASHA1) and 7 (RSASHA1-NSEC3-SHA1) are
/// verification-only legacy algorithms (RFC 9904 MUST-implement for
/// validation). Each vector is checked through the full `Rrsig::verify`
/// path, so algorithm identity (key tag and acceptance policy) is
/// exercised, not only the raw ring primitive.
#[cfg(feature = "dnssec-ring")]
#[test]
fn verifies_rsa_sha1_algorithms_5_and_7() {
    use crate::RecordType;
    for (algorithm, vector) in [
        (5u8, &crate::dnssec::test_support::RSA_SHA1_ALG5),
        (7, &crate::dnssec::test_support::RSA_SHA1_ALG7),
    ] {
        let mut key_wire = vec![0x01, 0x01, 0x03, algorithm];
        key_wire.extend_from_slice(vector.key);
        let key = Dnskey::parse(&key_wire).unwrap();
        let owner = Name::from_ascii("www.example.net").unwrap();
        let signer = Name::from_ascii("example.net").unwrap();
        let sig = Rrsig {
            type_covered: 1,
            algorithm,
            labels: 3,
            original_ttl: 3600,
            expiration: 2000000000,
            inception: 1000000000,
            key_tag: key.key_tag().unwrap(),
            signer: signer.clone(),
            signature: vector.signature,
        };
        let rr = ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::A,
            class: Class::In,
            ttl: 3600,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        };
        let signed = sig
            .signed_data(&owner, Class::In, std::slice::from_ref(&rr))
            .unwrap();
        assert_eq!(
            signed, vector.signed_data,
            "canonical data drifted for {algorithm}"
        );
        assert_eq!(
            sig.verify_at(
                &crypto::RingVerifier,
                &signer,
                &key,
                &owner,
                Class::In,
                std::slice::from_ref(&rr),
                1500000000
            ),
            Ok(()),
            "algorithm {algorithm}"
        );
        // Tampered RDATA is rejected.
        let mut tampered = rr.clone();
        tampered.rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(
            sig.verify(
                &crypto::RingVerifier,
                &signer,
                &key,
                &owner,
                Class::In,
                &[tampered]
            ),
            Err(SignatureError::Crypto(CryptoError::InvalidSignature)),
            "algorithm {algorithm}"
        );
    }
}

/// Algorithms 5 and 7 map to distinct DNSSEC algorithm identities: a
/// signature made for one must not verify under the other's key tag and
/// algorithm byte.
#[cfg(feature = "dnssec-ring")]
#[test]
fn rsa_sha1_algorithms_5_and_7_are_not_interchangeable() {
    use crate::RecordType;
    let v5 = &crate::dnssec::test_support::RSA_SHA1_ALG5;
    let v7 = &crate::dnssec::test_support::RSA_SHA1_ALG7;
    // Same RSA key for both, but different algorithm identity.
    let mut key5_wire = vec![0x01, 0x01, 0x03, 5];
    key5_wire.extend_from_slice(v5.key);
    let key5 = Dnskey::parse(&key5_wire).unwrap();
    let mut key7_wire = vec![0x01, 0x01, 0x03, 7];
    key7_wire.extend_from_slice(v7.key);
    let key7 = Dnskey::parse(&key7_wire).unwrap();
    assert_ne!(key5.key_tag(), key7.key_tag());

    let owner = Name::from_ascii("www.example.net").unwrap();
    let signer = Name::from_ascii("example.net").unwrap();
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 3600,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    // An algorithm-7 RRSIG presented under algorithm 5 identity must fail
    // the key-identity check before cryptography.
    let sig7 = Rrsig {
        type_covered: 1,
        algorithm: 7,
        labels: 3,
        original_ttl: 3600,
        expiration: 2000000000,
        inception: 1000000000,
        key_tag: key7.key_tag().unwrap(),
        signer: signer.clone(),
        signature: v7.signature,
    };
    assert_eq!(
        sig7.verify(
            &crypto::RingVerifier,
            &signer,
            &key5,
            &owner,
            Class::In,
            &[rr]
        ),
        Err(SignatureError::InvalidKey)
    );
}

/// RSAMD5 (1), DSA (3), DSA-NSEC3-SHA1 (6), GOST (12), Ed448 (16), and
/// private/unknown codes are unsupported and must never verify.
#[cfg(feature = "dnssec-ring")]
#[test]
fn unsupported_algorithms_are_rejected() {
    for algorithm in [0, 1, 3, 6, 12, 16, 17, 253, 254, 255] {
        assert_eq!(
            crypto::RingVerifier.verify(algorithm, &rsa_dummy_key(), b"data", b"sig"),
            Err(CryptoError::UnsupportedAlgorithm),
            "algorithm {algorithm} must be unsupported"
        );
    }
}

#[cfg(feature = "dnssec-ring")]
fn rsa_dummy_key() -> Vec<u8> {
    // Exponent 65537 then a small non-empty modulus; the algorithm gate
    // rejects before key parsing, so the exact key is irrelevant.
    vec![3, 1, 0, 1, 0x80, 0x01]
}
