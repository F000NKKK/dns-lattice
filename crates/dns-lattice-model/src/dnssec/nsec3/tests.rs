use super::Nsec3;

#[test]
fn parses_fields_and_empty_or_multiple_bitmap_windows() {
    let data = [
        1, 0x81, 0x01, 0x02, 2, 0xaa, 0xbb, 2, 0x12, 0x34, 0, 1, 0x40, 1, 1, 0x40,
    ];
    let record = Nsec3::parse(&data).unwrap();
    assert_eq!(
        (record.algorithm(), record.flags(), record.iterations()),
        (1, 0x81, 258)
    );
    assert!(record.opt_out());
    assert_eq!(record.salt(), &[0xaa, 0xbb]);
    assert_eq!(record.next_hash(), &[0x12, 0x34]);
    assert!(record.contains_type(1));
    assert!(record.contains_type(257));
    assert!(!record.contains_type(2));
    let empty = Nsec3::parse(&data[..10]).unwrap();
    assert!(!empty.contains_type(1));
}

#[test]
fn rejects_truncation_and_invalid_bitmap_windows() {
    let minimal = [1, 0, 0, 0, 0, 1, 42];
    for len in 0..minimal.len() {
        assert!(Nsec3::parse(&minimal[..len]).is_none());
    }
    assert!(Nsec3::parse(&minimal).is_some());
    assert!(Nsec3::parse(&[1, 0, 0, 0, 0, 0]).is_none());
    for bitmap in [
        &[0, 0][..],
        &[0, 1, 0][..],
        &[0, 2, 1][..],
        &[0, 1, 1, 0, 1, 1][..],
        &[0, 33][..],
    ] {
        let mut wire = minimal.to_vec();
        wire.extend_from_slice(bitmap);
        assert!(Nsec3::parse(&wire).is_none());
    }
    assert!(Nsec3::parse(&vec![0; 65536]).is_none());
}

#[test]
fn signed_data_keeps_nsec3_rdata_and_rejects_malformed_record() {
    use crate::dnssec::{CanonicalError, Rrsig};
    use crate::{Class, Name, RData, RecordType, ResourceRecord};
    let owner = Name::from_ascii("hash.example").unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let sig = Rrsig {
        type_covered: 50,
        algorithm: 15,
        labels: 2,
        original_ttl: 30,
        expiration: 20,
        inception: 10,
        key_tag: 0,
        signer: zone,
        signature: &[],
    };
    let data = vec![1, 0, 0, 0, 0, 1, 42];
    let mut record = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(50),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown {
            rtype: 50,
            data: data.clone(),
        },
    };
    assert!(
        sig.signed_data(&owner, Class::In, &[record.clone()])
            .unwrap()
            .ends_with(&data)
    );
    record.rdata = RData::Unknown {
        rtype: 50,
        data: vec![1, 0],
    };
    assert_eq!(
        sig.signed_data(&owner, Class::In, &[record]),
        Err(CanonicalError::InvalidRecord)
    );
}
