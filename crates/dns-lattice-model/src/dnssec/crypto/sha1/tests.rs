//! SHA-1 DS digest (type 1) tests.
//!
//! The vector is the RFC 4034 §5.4 example DNSKEY (`DsKey.Example.COM`,
//! algorithm 5, key tag 60485). RFC 4034 gives only its key tag, not a SHA-1
//! digest, so the expected digest is SHA-1 over the RFC 4034 canonical owner
//! (lowercased, length-prefixed: `dskey.example.com`) plus that exact DNSKEY
//! RDATA. The values were cross-checked with an independent Python
//! `hashlib.sha1` computation, and the same canonical form reproduces the
//! SHA-256 digest already asserted elsewhere in this crate, so the test does
//! not invent a claim about a digest the standards do not provide.

use super::*;
use crate::dnssec::Ds;

/// RFC 4034 §5.4 example DNSKEY RDATA in wire form.
const RFC4034_DNSKEY: &[u8] = &[
    1, 0, 3, 5, 1, 3, 158, 138, 36, 116, 24, 227, 24, 144, 59, 33, 90, 132, 138, 207, 213, 243,
    127, 2, 107, 212, 6, 45, 178, 108, 119, 76, 105, 9, 104, 213, 213, 109, 248, 191, 218, 145,
    230, 243, 109, 154, 39, 152, 136, 244, 19, 51, 53, 124, 94, 96, 41, 153, 13, 16, 253, 245, 102,
    48, 98, 165, 18, 118, 51, 38, 152, 10, 97, 93, 219, 241, 122, 5, 221, 252, 206, 126, 95, 179,
    171, 204, 160, 90, 49, 176, 149, 116, 82, 212, 82, 30, 131, 135, 7, 137, 6, 49, 21, 191, 151,
    246, 195, 8, 204, 245, 124, 220, 156, 231, 254, 16, 246, 237, 27, 208, 204, 6, 96, 3, 140, 80,
    220, 219, 15, 235, 150, 60, 47, 23,
];

/// SHA-1 digest of the canonical `dskey.example.com` owner and `RFC4034_DNSKEY`.
const RFC4034_SHA1_DS: [u8; 20] = [
    0x2b, 0xb1, 0x83, 0xaf, 0x5f, 0x22, 0x58, 0x81, 0x79, 0xa5, 0x3b, 0x0a, 0x98, 0x63, 0x1f, 0xad,
    0x1a, 0x29, 0x21, 0x18,
];

#[test]
fn sha1_digest_type_code_is_one() {
    assert_eq!(Sha1Digest.digest_type(), 1);
}

#[test]
fn sha1_ds_digest_matches_rfc4034_example_key() {
    let key = Dnskey::parse(RFC4034_DNSKEY).unwrap();
    let owner = Name::from_ascii("DsKey.Example.COM").unwrap();
    assert_eq!(Sha1Digest.digest(&owner, &key), RFC4034_SHA1_DS);

    // The digest is owner-case-insensitive (RFC 4034 canonical form).
    let lower = Name::from_ascii("dskey.example.com").unwrap();
    assert_eq!(Sha1Digest.digest(&lower, &key), RFC4034_SHA1_DS);

    // DS matching reuses the same canonical inputs.
    let ds = Ds {
        key_tag: 60485,
        algorithm: 5,
        digest_type: 1,
        digest: &RFC4034_SHA1_DS,
    };
    assert!(ds.matches_dnskey(&Sha1Digest, &owner, &key));
    assert!(!ds.matches_dnskey(&Sha1Digest, &Name::root(), &key));

    // Wrong tag, algorithm, digest type or truncated digest never match.
    assert!(!Ds { key_tag: 1, ..ds }.matches_dnskey(&Sha1Digest, &owner, &key));
    assert!(!Ds { algorithm: 8, ..ds }.matches_dnskey(&Sha1Digest, &owner, &key));
    assert!(
        !Ds {
            digest_type: 2,
            ..ds
        }
        .matches_dnskey(&Sha1Digest, &owner, &key)
    );
    assert!(
        !Ds {
            digest: &RFC4034_SHA1_DS[..19],
            ..ds
        }
        .matches_dnskey(&Sha1Digest, &owner, &key)
    );
}

#[test]
fn sha1_digest_length_is_twenty_bytes() {
    let key = Dnskey::parse(RFC4034_DNSKEY).unwrap();
    let owner = Name::from_ascii("DsKey.Example.COM").unwrap();
    assert_eq!(Sha1Digest.digest(&owner, &key).len(), 20);
}
