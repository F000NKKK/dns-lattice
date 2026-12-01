use super::*;
use crate::{
    Class, RData, RecordType,
    dnssec::{
        crypto::{RingVerifier, Sha256Digest, Sha384Digest},
        test_support::{ROOT_DNSKEY_RDATA, ROOT_DNSKEY_SIGNATURE, ROOT_DNSKEY_SIGNED_DATA},
    },
};

/// The reference material as bundled with Hickory 0.26.3
/// (`hickory-proto/src/dnssec/roots/20326.rsa` and `38696.rsa`): each file is
/// the raw DNSKEY public-key field (RFC 3110 be exponent + modulus), the same
/// bytes Hickory registers as its default root anchors. They are byte-for-byte
/// the base64 the crate embeds, re-verified here so the embedded material
/// cannot silently drift from the comparator.
mod hickory_reference {
    // Exact bytes of `hickory-proto/src/dnssec/roots/20326.rsa` and
    // `38696.rsa`, Hickory 0.26.3's default root anchors.

    pub(super) const KEY_20326: &[u8] = &[
        0x03, 0x01, 0x00, 0x01, 0xac, 0xff, 0xb4, 0x09, 0xbc, 0xc9, 0x39, 0xf8, 0x31, 0xf7, 0xa1,
        0xe5, 0xec, 0x88, 0xf7, 0xa5, 0x92, 0x55, 0xec, 0x53, 0x04, 0x0b, 0xe4, 0x32, 0x02, 0x73,
        0x90, 0xa4, 0xce, 0x89, 0x6d, 0x6f, 0x90, 0x86, 0xf3, 0xc5, 0xe1, 0x77, 0xfb, 0xfe, 0x11,
        0x81, 0x63, 0xaa, 0xec, 0x7a, 0xf1, 0x46, 0x2c, 0x47, 0x94, 0x59, 0x44, 0xc4, 0xe2, 0xc0,
        0x26, 0xbe, 0x5e, 0x98, 0xbb, 0xcd, 0xed, 0x25, 0x97, 0x82, 0x72, 0xe1, 0xe3, 0xe0, 0x79,
        0xc5, 0x09, 0x4d, 0x57, 0x3f, 0x0e, 0x83, 0xc9, 0x2f, 0x02, 0xb3, 0x2d, 0x35, 0x13, 0xb1,
        0x55, 0x0b, 0x82, 0x69, 0x29, 0xc8, 0x0d, 0xd0, 0xf9, 0x2c, 0xac, 0x96, 0x6d, 0x17, 0x76,
        0x9f, 0xd5, 0x86, 0x7b, 0x64, 0x7c, 0x3f, 0x38, 0x02, 0x9a, 0xbd, 0xc4, 0x81, 0x52, 0xeb,
        0x8f, 0x20, 0x71, 0x59, 0xec, 0xc5, 0xd2, 0x32, 0xc7, 0xc1, 0x53, 0x7c, 0x79, 0xf4, 0xb7,
        0xac, 0x28, 0xff, 0x11, 0x68, 0x2f, 0x21, 0x68, 0x1b, 0xf6, 0xd6, 0xab, 0xa5, 0x55, 0x03,
        0x2b, 0xf6, 0xf9, 0xf0, 0x36, 0xbe, 0xb2, 0xaa, 0xa5, 0xb3, 0x77, 0x8d, 0x6e, 0xeb, 0xfb,
        0xa6, 0xbf, 0x9e, 0xa1, 0x91, 0xbe, 0x4a, 0xb0, 0xca, 0xea, 0x75, 0x9e, 0x2f, 0x77, 0x3a,
        0x1f, 0x90, 0x29, 0xc7, 0x3e, 0xcb, 0x8d, 0x57, 0x35, 0xb9, 0x32, 0x1d, 0xb0, 0x85, 0xf1,
        0xb8, 0xe2, 0xd8, 0x03, 0x8f, 0xe2, 0x94, 0x19, 0x92, 0x54, 0x8c, 0xee, 0x0d, 0x67, 0xdd,
        0x45, 0x47, 0xe1, 0x1d, 0xd6, 0x3a, 0xf9, 0xc9, 0xfc, 0x1c, 0x54, 0x66, 0xfb, 0x68, 0x4c,
        0xf0, 0x09, 0xd7, 0x19, 0x7c, 0x2c, 0xf7, 0x9e, 0x79, 0x2a, 0xb5, 0x01, 0xe6, 0xa8, 0xa1,
        0xca, 0x51, 0x9a, 0xf2, 0xcb, 0x9b, 0x5f, 0x63, 0x67, 0xe9, 0x4c, 0x0d, 0x47, 0x50, 0x24,
        0x51, 0x35, 0x7b, 0xe1, 0xb5,
    ];

    pub(super) const KEY_38696: &[u8] = &[
        0x03, 0x01, 0x00, 0x01, 0xaf, 0x7a, 0x8d, 0xeb, 0xa4, 0x9d, 0x99, 0x5a, 0x79, 0x2a, 0xef,
        0xc8, 0x02, 0x63, 0xe9, 0x91, 0xef, 0xdb, 0xc8, 0x61, 0x38, 0xa9, 0x31, 0xde, 0xb2, 0xc6,
        0x5d, 0x56, 0x82, 0xea, 0xb5, 0xd3, 0xb0, 0x37, 0x38, 0xe3, 0xdf, 0xdc, 0x89, 0xd9, 0x6d,
        0xa6, 0x4c, 0x86, 0xc0, 0x22, 0x4d, 0x9c, 0xe0, 0x25, 0x14, 0xd2, 0x85, 0xda, 0x30, 0x68,
        0xb1, 0x90, 0x54, 0xe5, 0xe7, 0x87, 0xb2, 0x96, 0x90, 0x58, 0xe9, 0x8e, 0x12, 0x56, 0x6c,
        0x8c, 0x80, 0x8c, 0x40, 0xc0, 0xb7, 0x69, 0xe1, 0xdb, 0x1a, 0x24, 0xa1, 0xbd, 0x9b, 0x31,
        0xe3, 0x03, 0x18, 0x4a, 0x31, 0xfc, 0x7b, 0xb5, 0x6b, 0x85, 0xbb, 0xba, 0x8a, 0xbc, 0x02,
        0xcd, 0x50, 0x40, 0xa4, 0x44, 0xa3, 0x6d, 0x47, 0x69, 0x59, 0x69, 0x84, 0x9e, 0x16, 0xad,
        0x85, 0x6b, 0xb5, 0x8e, 0x8f, 0xac, 0x88, 0x55, 0x22, 0x44, 0x00, 0x31, 0x9b, 0xda, 0xb2,
        0x24, 0xd8, 0x3f, 0xc0, 0xe6, 0x6a, 0xab, 0x32, 0xff, 0x74, 0xbf, 0xea, 0xf0, 0xf9, 0x1c,
        0x45, 0x4e, 0x68, 0x50, 0xa1, 0x29, 0x52, 0x07, 0xbb, 0xd4, 0xcd, 0xde, 0x8f, 0x6f, 0xfb,
        0x08, 0xfa, 0xa9, 0x75, 0x5c, 0x2e, 0x32, 0x84, 0xef, 0xa0, 0x1f, 0x99, 0x39, 0x3e, 0x18,
        0x78, 0x6c, 0xb1, 0x32, 0xf1, 0xe6, 0x6e, 0xbc, 0x65, 0x17, 0x31, 0x8e, 0x1c, 0xe8, 0xa3,
        0xb7, 0x33, 0x7e, 0xbb, 0x54, 0xd0, 0x35, 0xab, 0x57, 0xd9, 0x70, 0x6e, 0xcd, 0x93, 0x50,
        0xd4, 0xaf, 0xac, 0xd8, 0x25, 0xe4, 0x3c, 0x86, 0x68, 0xee, 0xce, 0x89, 0x81, 0x9c, 0xaf,
        0x68, 0x17, 0xaf, 0x62, 0xdc, 0x4f, 0xbd, 0x82, 0xf0, 0xe3, 0x3f, 0x66, 0x47, 0xb2, 0xb6,
        0xbd, 0xa1, 0x75, 0xf1, 0x46, 0x07, 0xf5, 0x9f, 0x46, 0x35, 0x45, 0x1e, 0x6b, 0x27, 0xdf,
        0x28, 0x2e, 0xf7, 0x3d, 0x87,
    ];
}

fn rsa_dnskey(algorithm: u8, rsa: &[u8]) -> Vec<u8> {
    let mut rdata = vec![0x01, 0x01, 0x03, algorithm];
    rdata.extend_from_slice(rsa);
    rdata
}

#[test]
fn default_root_set_has_both_current_root_ksks_and_is_never_empty() {
    let set = TrustAnchorSet::root();
    assert_eq!(set.len(), 2);
    assert!(!set.is_empty());
    assert_eq!(set, TrustAnchorSet::default());

    let tags: Vec<(u16, u8)> = set.iter().map(|a| (a.key_tag(), a.algorithm())).collect();
    assert_eq!(tags, vec![(20326, 8), (38696, 8)]);
    for anchor in set.iter() {
        assert_eq!(anchor.owner(), &Name::root());
        assert_eq!(anchor.flags(), 257);
        assert_eq!(anchor.dnskey().protocol(), 3);
    }
    assert!(set.find(&Name::root(), 8, 20326).is_some());
    assert!(set.find(&Name::root(), 8, 38696).is_some());
    assert!(set.find(&Name::root(), 8, 1).is_none());
    assert!(set.find(&Name::root(), 13, 20326).is_none());
}

#[test]
fn embedded_root_material_matches_the_hickory_0263_reference() {
    let set = TrustAnchorSet::root();
    let ksk2018 = set.find(&Name::root(), 8, 20326).unwrap();
    let ksk2024 = set.find(&Name::root(), 8, 38696).unwrap();
    assert_eq!(ksk2018.dnskey().public_key(), hickory_reference::KEY_20326);
    assert_eq!(ksk2024.dnskey().public_key(), hickory_reference::KEY_38696);
    // Each bundled anchor must reconstruct exactly the DNSKEY RDATA: flags
    // 257, protocol 3, algorithm 8, then the reference key material.
    for (anchor, key) in [
        (ksk2018, hickory_reference::KEY_20326),
        (ksk2024, hickory_reference::KEY_38696),
    ] {
        let mut expected = vec![0x01, 0x01, 0x03, 0x08];
        expected.extend_from_slice(key);
        assert_eq!(anchor.rdata(), expected.as_slice());
    }
}

#[test]
fn unsupported_legacy_root_reference_would_not_be_accepted() {
    // Guard against a future "just reuse Hickory's set" shortcut: verify the
    // algorithm gate rejects the RFC 4034 SHA-1 digest fixture key material
    // when presented as an anchor with an unsupported algorithm.
    let mut rdata = vec![0x01, 0x01, 0x03, 5];
    rdata.extend_from_slice(&[0x03, 0x01, 0x00, 0x01, 0x80]);
    assert_eq!(
        TrustAnchor::new(Name::root(), rdata),
        Err(AnchorError::UnsupportedAlgorithm)
    );
}

#[test]
fn anchor_construction_rejects_malformed_or_unsupported_keys() {
    let owner = Name::from_ascii("example.com").unwrap();

    // Too short for a DNSKEY header.
    assert_eq!(
        TrustAnchor::new(owner.clone(), vec![0x01, 0x01]),
        Err(AnchorError::InvalidDnskey)
    );
    // Protocol must be 3.
    let mut bad_protocol = vec![0x01, 0x01, 0x02, 0x08];
    bad_protocol.extend_from_slice(&[0x03, 0x01, 0x00, 0x01, 0x80]);
    assert_eq!(
        TrustAnchor::new(owner.clone(), bad_protocol),
        Err(AnchorError::InvalidProtocol)
    );
    // The zone-key flag (0x0100) must be set; a flags word of 1 is not a
    // zone key.
    let mut no_zone = vec![0x00, 0x01, 0x03, 0x08];
    no_zone.extend_from_slice(&[0x03, 0x01, 0x00, 0x01, 0x80]);
    assert_eq!(
        TrustAnchor::new(owner.clone(), no_zone),
        Err(AnchorError::NotZoneKey)
    );

    // Supported algorithms each require a key of the exact length.
    for (algorithm, len) in [(8u8, 8usize), (10, 8), (13, 64), (14, 96), (15, 32)] {
        let mut good_key = Vec::new();
        if algorithm == 8 || algorithm == 10 {
            good_key.extend_from_slice(&[0x03, 0x01, 0x00, 0x01]);
            good_key.extend(std::iter::repeat_n(0x80, len - 4));
        } else {
            good_key = vec![0x80; len];
        }
        let mut rdata = vec![0x01, 0x01, 0x03, algorithm];
        rdata.extend_from_slice(&good_key);
        let anchor = TrustAnchor::new(owner.clone(), rdata.clone()).unwrap();
        assert_eq!(anchor.algorithm(), algorithm);
        // A key with a structurally impossible body is rejected for every
        // supported algorithm: an RSA key whose exponent-length header claims
        // more bytes than are present, or a fixed-width key one byte short.
        if algorithm == 8 || algorithm == 10 {
            let broken = vec![0x01, 0x01, 0x03, algorithm, 0x05, 0x00, 0x01];
            assert_eq!(
                TrustAnchor::new(owner.clone(), broken),
                Err(AnchorError::UnsupportedAlgorithm),
                "algorithm {algorithm} malformed RSA key must be rejected"
            );
        } else {
            rdata.pop();
            assert_eq!(
                TrustAnchor::new(owner.clone(), rdata),
                Err(AnchorError::UnsupportedAlgorithm),
                "algorithm {algorithm} truncated key must be rejected"
            );
        }
    }

    // Unsupported algorithm numbers, including RSA/SHA-1 and GOST.
    for algorithm in [1u8, 3, 5, 7, 12, 16, 253] {
        let mut rdata = vec![0x01, 0x01, 0x03, algorithm];
        rdata.extend_from_slice(&[0x03, 0x01, 0x00, 0x01, 0x80]);
        assert_eq!(
            TrustAnchor::new(owner.clone(), rdata),
            Err(AnchorError::UnsupportedAlgorithm)
        );
    }
}

#[test]
fn set_construction_accepts_multiple_anchors_and_rejects_empty() {
    let anchor =
        TrustAnchor::new(Name::root(), rsa_dnskey(8, hickory_reference::KEY_20326)).unwrap();
    let other = TrustAnchor::new(
        Name::from_ascii("example.com").unwrap(),
        rsa_dnskey(8, hickory_reference::KEY_38696),
    )
    .unwrap();

    let set = TrustAnchorSet::new(vec![anchor.clone()]).unwrap();
    assert_eq!(set.len(), 1);
    let after_add = set.clone().with_added(other.clone());
    assert_eq!(after_add.len(), 2);
    // Adding an exact duplicate is a no-op, so a set never grows unbounded and
    // never becomes ambiguous.
    assert_eq!(after_add.clone().with_added(other.clone()), after_add);
    assert_eq!(after_add.anchors_for(&Name::root()).count(), 1);
    assert_eq!(after_add.anchors_for(anchor.owner()).count(), 1);

    assert_eq!(TrustAnchorSet::new(Vec::new()), Err(AnchorError::EmptySet));
    // Only duplicates is the same as empty once collapsed.
    let only_dupes = vec![anchor.clone(), anchor.clone()];
    assert_eq!(TrustAnchorSet::new(only_dupes).unwrap().len(), 1);
}

#[test]
fn replacement_is_explicit_and_rejects_empty() {
    // Replacing the root set with a single custom anchor.
    let custom = TrustAnchor::new(
        Name::from_ascii("example.com").unwrap(),
        rsa_dnskey(8, hickory_reference::KEY_38696),
    )
    .unwrap();
    let replaced = TrustAnchorSet::replace_root(vec![custom.clone()]).unwrap();
    assert_eq!(replaced.len(), 1);
    assert!(replaced.anchors_for(&Name::root()).next().is_none());
    assert_eq!(replaced.anchors_for(custom.owner()).count(), 1);

    // In-place replacement never clears the set on failure.
    let mut set = TrustAnchorSet::root();
    assert_eq!(set.replace(Vec::new()), Err(AnchorError::EmptySet));
    assert_eq!(set.len(), 2, "failed replace must not mutate the set");
    let single =
        TrustAnchor::new(Name::root(), rsa_dnskey(8, hickory_reference::KEY_20326)).unwrap();
    set.replace(vec![single]).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(
        set,
        TrustAnchorSet::new(set.iter().cloned().collect()).unwrap()
    );
}

#[test]
fn sorted_order_is_stable_and_owner_first() {
    let root = TrustAnchor::new(Name::root(), rsa_dnskey(8, hickory_reference::KEY_20326)).unwrap();
    let child = TrustAnchor::new(
        Name::from_ascii("example.com").unwrap(),
        rsa_dnskey(8, hickory_reference::KEY_38696),
    )
    .unwrap();
    let set = TrustAnchorSet::new(vec![child.clone(), root.clone()]).unwrap();
    let sorted = set.sorted();
    assert_eq!(sorted[0].owner(), &Name::root());
    assert_eq!(sorted[1].owner(), child.owner());
}

#[test]
fn authenticates_a_root_dnskey_rrset_signed_for_this_anchor() {
    let owner = Name::root();
    let anchor = TrustAnchor::new(owner.clone(), ROOT_DNSKEY_RDATA.to_vec()).unwrap();
    let set = TrustAnchorSet::new(vec![anchor]).unwrap();
    let rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(48),
        class: Class::In,
        ttl: 3600,
        rdata: RData::Unknown {
            rtype: 48,
            data: ROOT_DNSKEY_RDATA.to_vec(),
        },
    };
    let sig = Rrsig {
        type_covered: 48,
        algorithm: 8,
        labels: 0,
        original_ttl: 3600,
        expiration: 2_000_000_000,
        inception: 1_000_000_000,
        key_tag: crate::dnssec::Dnskey::parse(ROOT_DNSKEY_RDATA)
            .unwrap()
            .key_tag()
            .unwrap(),
        signer: owner.clone(),
        signature: ROOT_DNSKEY_SIGNATURE,
    };
    let signed = sig
        .signed_data(&owner, Class::In, std::slice::from_ref(&rr))
        .unwrap();
    assert_eq!(signed, ROOT_DNSKEY_SIGNED_DATA, "canonical data drifted");

    let now = 1_500_000_000;
    assert_eq!(
        set.authenticate_dnskey_rrset(
            &Sha256Digest,
            &RingVerifier,
            &owner,
            std::slice::from_ref(&rr),
            &sig,
            now
        ),
        Ok(())
    );

    // Expired window.
    assert_eq!(
        set.authenticate_dnskey_rrset(
            &Sha256Digest,
            &RingVerifier,
            &owner,
            std::slice::from_ref(&rr),
            &sig,
            2_000_000_001
        ),
        Err(AnchorError::Signature(
            crate::dnssec::DnskeyAuthenticationError::Signature(
                crate::dnssec::SignatureError::OutsideValidityPeriod
            )
        ))
    );

    // Tampered DNSKEY record.
    let mut tampered = rr.clone();
    if let RData::Unknown { data, .. } = &mut tampered.rdata {
        *data.last_mut().unwrap() ^= 1;
    }
    let tampered_result =
        set.authenticate_dnskey_rrset(&Sha256Digest, &RingVerifier, &owner, &[tampered], &sig, now);
    assert!(tampered_result.is_err(), "got {tampered_result:?}");

    // A SHA-384 digest computed over the same anchor key matches the same
    // key: digest type is only a selector, not a downgrade check. The anchor
    // set uses whatever digest the caller supplies.
    assert_eq!(
        set.authenticate_dnskey_rrset(
            &Sha384Digest,
            &RingVerifier,
            &owner,
            std::slice::from_ref(&rr),
            &sig,
            now
        ),
        Ok(())
    );

    // An RRset whose DNSKEY does not match the anchor never authenticates.
    let other_rr = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(48),
        class: Class::In,
        ttl: 3600,
        rdata: RData::Unknown {
            rtype: 48,
            data: rsa_dnskey(8, hickory_reference::KEY_20326),
        },
    };
    assert_eq!(
        set.authenticate_dnskey_rrset(
            &Sha256Digest,
            &RingVerifier,
            &owner,
            std::slice::from_ref(&other_rr),
            &sig,
            now
        ),
        Err(AnchorError::NoMatchingAnchor)
    );

    // Empty RRset is rejected before any signature work.
    assert_eq!(
        set.authenticate_dnskey_rrset(&Sha256Digest, &RingVerifier, &owner, &[], &sig, now),
        Err(AnchorError::EmptyDnskeyRrset)
    );
}

#[test]
fn bundled_root_anchors_carry_a_1024_to_8192_bit_modulus() {
    for anchor in TrustAnchorSet::root().iter() {
        let key = anchor.dnskey();
        let rsa = key.public_key();
        let exponent_len = usize::from(rsa[0]);
        let modulus = &rsa[1 + exponent_len..];
        let bits = (modulus.len() - 1) * 8 + (8 - modulus[0].leading_zeros() as usize);
        assert!((1024..=8192).contains(&bits), "modulus {bits} bits");
    }
}
