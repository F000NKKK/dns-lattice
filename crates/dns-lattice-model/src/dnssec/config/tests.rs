use super::*;
use crate::dnssec::anchors::{TrustAnchor, TrustAnchorSet};

#[test]
fn algorithm_codes_round_trip_to_the_full_validation_matrix() {
    for algorithm in DnssecAlgorithm::ALL {
        assert_eq!(
            DnssecAlgorithm::from_code(algorithm.code()),
            Some(algorithm)
        );
    }
    // Final 2.0 verification matrix: 5, 7, 8, 10, 13, 14, 15.
    assert_eq!(
        DnssecAlgorithm::ALL.map(|a| a.code()),
        [5, 7, 8, 10, 13, 14, 15]
    );
    assert_eq!(
        DnssecAlgorithm::from_code(5),
        Some(DnssecAlgorithm::RsaSha1)
    );
    assert_eq!(
        DnssecAlgorithm::from_code(7),
        Some(DnssecAlgorithm::RsaSha1Nsec3Sha1)
    );
    // RSAMD5 (1), DSA (3), DSA-NSEC3 (6), GOST (12), Ed448 (16), and
    // private/unknown codes stay unsupported.
    for code in [
        0u8, 1, 2, 3, 4, 6, 9, 11, 12, 16, 17, 199, 200, 253, 254, 255,
    ] {
        assert_eq!(DnssecAlgorithm::from_code(code), None, "code {code}");
    }
}

#[test]
fn legacy_algorithms_are_marked_verification_only() {
    assert!(DnssecAlgorithm::RsaSha1.is_legacy_verification_only());
    assert!(DnssecAlgorithm::RsaSha1Nsec3Sha1.is_legacy_verification_only());
    for algorithm in [
        DnssecAlgorithm::RsaSha256,
        DnssecAlgorithm::RsaSha512,
        DnssecAlgorithm::EcdsaP256Sha256,
        DnssecAlgorithm::EcdsaP384Sha384,
        DnssecAlgorithm::Ed25519,
    ] {
        assert!(!algorithm.is_legacy_verification_only());
    }
}

#[test]
fn digest_type_codes_round_trip_to_the_full_validation_matrix() {
    for digest_type in DsDigestType::ALL {
        assert_eq!(
            DsDigestType::from_code(digest_type.code()),
            Some(digest_type)
        );
    }
    // Final 2.0 matrix: 1 (SHA-1), 2 (SHA-256), 4 (SHA-384).
    assert_eq!(DsDigestType::ALL.map(|d| d.code()), [1, 2, 4]);
    assert_eq!(DsDigestType::from_code(1), Some(DsDigestType::Sha1));
    assert!(DsDigestType::Sha1.is_legacy_verification_only());
    assert!(!DsDigestType::Sha256.is_legacy_verification_only());
    assert!(!DsDigestType::Sha384.is_legacy_verification_only());
    // GOST (3) and other/unknown codes stay unsupported.
    for code in [0u8, 3, 5, 6, 255] {
        assert_eq!(DsDigestType::from_code(code), None, "code {code}");
    }
}

#[test]
fn config_defaults_accept_every_supported_algorithm_and_digest() {
    let config = DnssecConfig::new(TrustAnchorSet::root());
    assert_eq!(config.algorithms, DnssecAlgorithm::ALL.to_vec());
    assert_eq!(config.digest_types, DsDigestType::ALL.to_vec());
    for algorithm in DnssecAlgorithm::ALL {
        assert!(config.accepts_algorithm(algorithm));
    }
    for digest_type in DsDigestType::ALL {
        assert!(config.accepts_digest(digest_type));
    }
    assert_eq!(config.anchors.len(), 2);
}

#[test]
fn narrowing_algorithms_and_digests_dedupes_sorts_and_rejects_empty() {
    let config = DnssecConfig::new(TrustAnchorSet::root());
    let narrowed = config
        .clone()
        .with_algorithms([
            DnssecAlgorithm::Ed25519,
            DnssecAlgorithm::EcdsaP256Sha256,
            DnssecAlgorithm::Ed25519,
        ])
        .unwrap();
    assert_eq!(
        narrowed.algorithms,
        vec![DnssecAlgorithm::EcdsaP256Sha256, DnssecAlgorithm::Ed25519]
    );
    assert!(!narrowed.accepts_algorithm(DnssecAlgorithm::RsaSha256));

    let narrowed = config
        .clone()
        .with_digest_types([DsDigestType::Sha384])
        .unwrap();
    assert_eq!(narrowed.digest_types, vec![DsDigestType::Sha384]);
    assert!(!narrowed.accepts_digest(DsDigestType::Sha256));

    assert_eq!(
        config.clone().with_algorithms(std::iter::empty()).err(),
        Some(ConfigError::NoAlgorithms)
    );
    assert_eq!(
        config.clone().with_digest_types(std::iter::empty()).err(),
        Some(ConfigError::NoDigestTypes)
    );
}

#[test]
fn config_is_send_sync_and_clone_produces_an_independent_anchor_set() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DnssecConfig>();
    assert_send_sync::<DnssecAlgorithm>();
    assert_send_sync::<DsDigestType>();

    let mut config = DnssecConfig::new(TrustAnchorSet::root());
    let clone = config.clone();
    let extra = TrustAnchor::new(crate::Name::from_ascii("example.com").unwrap(), {
        let mut rdata = vec![0x01, 0x01, 0x03, 15];
        rdata.extend_from_slice(&[0x11; 32]);
        rdata
    })
    .unwrap();
    config.anchors = config.anchors.with_added(extra);
    assert_eq!(config.anchors.len(), 3);
    assert_eq!(clone.anchors.len(), 2);
}

/// Contract test for the feature graph: the validator foundation always
/// enables the SHA-2 digests and ring backend it depends on, so code behind
/// `dnssec-validation` can rely on them and helper-only builds stay
/// helper-only. This is the model-crate half of the acceptance matrix.
#[cfg(all(
    feature = "dnssec-validation",
    feature = "dnssec-sha2",
    feature = "dnssec-ring"
))]
#[test]
fn validation_feature_implies_sha2_and_ring() {
    use crate::dnssec::crypto::{
        DsDigest, RingVerifier, Sha256Digest, Sha384Digest, SignatureVerifier,
    };
    assert_eq!(Sha256Digest.digest_type(), DsDigestType::Sha256.code());
    assert_eq!(Sha384Digest.digest_type(), DsDigestType::Sha384.code());
    // ring backend is present and rejects an unsupported code.
    assert_eq!(
        RingVerifier.verify(12, &[], &[], &[]),
        Err(crate::dnssec::crypto::CryptoError::UnsupportedAlgorithm)
    );
}
