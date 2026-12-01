use super::super::RingVerifier;
use super::*;
use crate::dnssec::crypto::SignatureVerifier;

#[path = "tests/testdata/rsa_fixtures.rs"]
mod rsa_fixtures;

const PROBE: &[u8] = rsa_fixtures::PROBE;
use rsa_fixtures::{
    KEY_1016, KEY_1024, KEY_8192, SIG_1024_SHA256, SIG_1024_SHA512, SIG_8192_SHA256,
    SIG_8192_SHA512,
};

mod boundary {
    use super::super::CryptoError;
    use super::components;
    use super::*;
    use super::{
        KEY_1016, KEY_1024, KEY_8192, PROBE, SIG_1024_SHA256, SIG_1024_SHA512, SIG_8192_SHA256,
        SIG_8192_SHA512,
    };

    // Pin the documented DNSSEC RSA size range by exercising the exact ring
    // verification algorithms the backend selects, through ring's public
    // one-shot verifier, at the 1024/8192-bit boundary and just outside it.
    // This is independent of the private `components()` parser and of the
    // backend wrapper, so an upstream ring range change fails here first.
    #[test]
    fn ring_backend_enforces_the_documented_1024_to_8192_bit_range() {
        use ring::signature::{
            RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        };
        let (exponent, modulus_1024) = split(KEY_1024);
        let (_, modulus_8192) = split(KEY_8192);
        let (_, modulus_1016) = split(KEY_1016);
        let check256 = |n: &[u8], e: &[u8], signature: &[u8]| {
            ring::signature::RsaPublicKeyComponents { n, e }.verify(
                &RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                PROBE,
                signature,
            )
        };
        let check512 = |n: &[u8], e: &[u8], signature: &[u8]| {
            ring::signature::RsaPublicKeyComponents { n, e }.verify(
                &RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                PROBE,
                signature,
            )
        };
        // Accepted: exactly 1024 and 8192 bits, for both supported hashes.
        assert!(check256(modulus_1024, exponent, SIG_1024_SHA256).is_ok());
        assert!(check512(modulus_1024, exponent, SIG_1024_SHA512).is_ok());
        assert!(check256(modulus_8192, exponent, SIG_8192_SHA256).is_ok());
        assert!(check512(modulus_8192, exponent, SIG_8192_SHA512).is_ok());
        // Rejected: a 1016-bit modulus is below the 1024-bit floor.
        assert!(check256(modulus_1016, exponent, SIG_1024_SHA256).is_err());
        // Rejected: a modulus one byte longer than an 8192-bit value is above
        // the ceiling.
        let mut oversized = vec![0x01];
        oversized.extend_from_slice(modulus_8192);
        assert!(check256(&oversized, exponent, SIG_8192_SHA256).is_err());
        // A modulus just above 8192 bits (8193 bits) is rejected.
        let mut above = modulus_8192.to_vec();
        above[0] = 0x81;
        above.insert(0, 0x01);
        assert!(check256(&above, exponent, SIG_8192_SHA256).is_err());
    }

    fn split(key: &[u8]) -> (&[u8], &[u8]) {
        components(key).unwrap()
    }

    #[test]
    fn rsa_sha256_verifies_1024_and_8192_keys() {
        assert_eq!(
            RingVerifier.verify(8, KEY_1024, PROBE, SIG_1024_SHA256),
            Ok(())
        );
        assert_eq!(
            RingVerifier.verify(8, KEY_8192, PROBE, SIG_8192_SHA256),
            Ok(())
        );
        assert_eq!(
            RingVerifier.verify(8, KEY_1016, PROBE, SIG_1024_SHA256),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn rsa_sha512_verifies_1024_and_8192_keys() {
        assert_eq!(
            RingVerifier.verify(10, KEY_1024, PROBE, SIG_1024_SHA512),
            Ok(())
        );
        assert_eq!(
            RingVerifier.verify(10, KEY_8192, PROBE, SIG_8192_SHA512),
            Ok(())
        );
    }

    #[test]
    fn rsa_key_size_and_signature_are_independent_checks() {
        // A valid 1024-bit signature never verifies under another key, and a
        // truncated signature is rejected.
        assert_eq!(
            RingVerifier.verify(8, KEY_8192, PROBE, SIG_1024_SHA256),
            Err(CryptoError::InvalidSignature)
        );
        let mut short = SIG_1024_SHA256.to_vec();
        short.truncate(short.len() - 1);
        assert_eq!(
            RingVerifier.verify(8, KEY_1024, PROBE, &short),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn rsa_hash_algorithm_is_not_interchangeable() {
        // A SHA-512 signature must not verify as algorithm 8, or vice versa.
        assert_eq!(
            RingVerifier.verify(8, KEY_1024, PROBE, SIG_1024_SHA512),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            RingVerifier.verify(10, KEY_1024, PROBE, SIG_1024_SHA256),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn rsa_signature_must_match_the_exact_message() {
        for (algorithm, key, signature) in [
            (8u8, KEY_1024, SIG_1024_SHA256),
            (10, KEY_1024, SIG_1024_SHA512),
        ] {
            let mut altered = PROBE.to_vec();
            altered[0] ^= 1;
            assert_eq!(
                RingVerifier.verify(algorithm, key, &altered, signature),
                Err(CryptoError::InvalidSignature)
            );
        }
    }

    #[test]
    fn malformed_rsa_keys_are_rejected_before_verification() {
        // Truncated exponent header, empty modulus, empty exponent, or an
        // exponent-length field that exceeds the key.
        for key in [
            &[5u8, 1, 0, 1][..],
            &[3u8, 1, 0, 1][..],
            &[0u8, 0, 0][..],
            &[3u8, 1, 0, 1, 0][..],
        ] {
            for algorithm in [5u8, 7, 8, 10] {
                assert_eq!(
                    RingVerifier.verify(algorithm, key, PROBE, SIG_1024_SHA256),
                    Err(CryptoError::InvalidSignature),
                    "algorithm {algorithm} key {key:?}"
                );
            }
        }
    }

    /// Algorithm 5/7 signatures are RSA/SHA-1; a SHA-256 signature must
    /// not verify as a SHA-1 algorithm, and vice versa, so the hash
    /// cannot be confused across the legacy/current split.
    #[test]
    fn rsa_sha1_algorithms_reject_sha2_signatures() {
        // A SHA-256 signature must not verify as a SHA-1 algorithm (5/7),
        // and a SHA-512 signature must not either, so the hash cannot be
        // confused across the legacy/current split.
        for algorithm in [5u8, 7] {
            assert_eq!(
                RingVerifier.verify(algorithm, KEY_1024, PROBE, SIG_1024_SHA256),
                Err(CryptoError::InvalidSignature),
                "algorithm {algorithm} must reject a SHA-256 signature"
            );
            assert_eq!(
                RingVerifier.verify(algorithm, KEY_1024, PROBE, SIG_1024_SHA512),
                Err(CryptoError::InvalidSignature),
                "algorithm {algorithm} must reject a SHA-512 signature"
            );
        }
    }
}

mod parser {
    use super::super::CryptoError;
    use super::components;
    use super::*;

    #[test]
    fn parses_rsa_wire_exponents_and_rejects_nonminimal_or_truncated_keys() {
        assert_eq!(
            components(&[3, 1, 0, 1, 0x80]),
            Some((&[1, 0, 1][..], &[0x80][..]))
        );
        for key in [
            &[][..],
            &[0][..],
            &[0, 1][..],
            &[0, 0, 3, 1, 0, 1, 0x80][..],
            &[1, 0, 1][..],
            &[1, 1, 0][..],
            &[3, 1, 0][..],
            &[1, 1][..],
        ] {
            assert!(components(key).is_none(), "{key:?}");
        }
        let mut long = vec![0, 1, 0];
        long.extend_from_slice(&[1; 256]);
        long.push(0x80);
        assert_eq!(components(&long).unwrap().0.len(), 256);
    }

    #[test]
    fn checks_rsa_sha256_and_sha512_and_detects_tampering() {
        use crate::dnssec::{Dnskey, Rrsig, SignatureError};
        use crate::{Class, Name, RData, RecordType, ResourceRecord};

        // Independent fixtures were signed with Python cryptography; the
        // corresponding private key is not stored in the repository.
        let public = include_bytes!("../../../../../tests/data/dnssec-rsa-key.bin");
        let sig256 = include_bytes!("../../../../../tests/data/dnssec-rsa-sha256.bin");
        let sig512 = include_bytes!("../../../../../tests/data/dnssec-rsa-sha512.bin");
        let owner = Name::from_ascii("www.example.com").unwrap();
        let signer = Name::from_ascii("example.com").unwrap();
        for (algorithm, signature) in [(8, &sig256[..]), (10, &sig512[..])] {
            let mut wire = vec![1, 1, 3, algorithm];
            wire.extend_from_slice(public);
            let key = Dnskey::parse(&wire).unwrap();
            let mut sig = Rrsig {
                type_covered: 1,
                algorithm,
                labels: 3,
                original_ttl: 300,
                expiration: 10,
                inception: 1,
                key_tag: key.key_tag().unwrap(),
                signer: signer.clone(),
                signature,
            };
            let mut rr = ResourceRecord {
                name: owner.clone(),
                rtype: RecordType::A,
                class: Class::In,
                ttl: 1,
                rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            };
            assert_eq!(
                sig.verify_at(
                    &RingVerifier,
                    &signer,
                    &key,
                    &owner,
                    Class::In,
                    std::slice::from_ref(&rr),
                    1
                ),
                Ok(())
            );
            sig.signature = &signature[..signature.len() - 1];
            assert_eq!(
                sig.verify(
                    &RingVerifier,
                    &signer,
                    &key,
                    &owner,
                    Class::In,
                    std::slice::from_ref(&rr)
                ),
                Err(SignatureError::Crypto(CryptoError::InvalidSignature))
            );
            sig.signature = signature;
            rr.rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2));
            assert_eq!(
                sig.verify(&RingVerifier, &signer, &key, &owner, Class::In, &[rr]),
                Err(SignatureError::Crypto(CryptoError::InvalidSignature))
            );
        }
    }
}
