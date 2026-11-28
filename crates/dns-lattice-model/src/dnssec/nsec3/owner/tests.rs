use super::*;

#[test]
fn decodes_canonical_base32hex_and_checks_zone_and_length() {
    let mut wire = vec![1, 0, 0, 0, 0, 20];
    wire.extend_from_slice(&[0; 20]);
    let record = Nsec3::parse(&wire).unwrap();
    let owner = Name::from_ascii("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM.example").unwrap();
    let zone = Name::from_ascii("example").unwrap();
    assert_eq!(
        record.owner_hash(&owner, &zone).unwrap(),
        [
            0x06, 0x53, 0x68, 0xab, 0xee, 0xd7, 0xec, 0x6e, 0x9f, 0xeb, 0xa9, 0x6b, 0x8c, 0x8b,
            0xc3, 0xe8, 0xb7, 0x91, 0xf7, 0x16
        ]
    );
    assert!(record.owner_hash(&owner, &Name::root()).is_none());
    assert!(
        record
            .owner_hash(&Name::from_ascii("z.example").unwrap(), &zone)
            .is_none()
    );
    assert!(
        record
            .owner_hash(
                &Name::from_ascii("0p9mhaveqvm6t7vbl5lop2u3t2rp3toz.example").unwrap(),
                &zone
            )
            .is_none()
    );
    let short = Nsec3::parse(&[1, 0, 0, 0, 0, 1, 42]).unwrap();
    assert_eq!(
        short.owner_hash(&Name::from_ascii("04.example").unwrap(), &zone),
        Some(vec![1])
    );
    assert!(
        short
            .owner_hash(&Name::from_ascii("05.example").unwrap(), &zone)
            .is_none()
    );
}

#[test]
fn compares_open_hash_intervals_and_wraparound() {
    let record = Nsec3::parse(&[1, 0, 0, 0, 0, 1, 10]).unwrap();
    assert_eq!(record.covers_hash(&[2], &[5]), Some(true));
    assert_eq!(record.covers_hash(&[2], &[2]), Some(false));
    assert_eq!(record.covers_hash(&[2], &[10]), Some(false));
    assert_eq!(record.covers_hash(&[20], &[1]), Some(true));
    assert_eq!(record.covers_hash(&[20], &[15]), Some(false));
    assert_eq!(record.covers_hash(&[10], &[11]), Some(true));
    assert_eq!(record.covers_hash(&[10], &[10]), Some(false));
    assert_eq!(record.covers_hash(&[], &[1]), None);
}
