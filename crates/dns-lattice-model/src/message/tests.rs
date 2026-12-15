use super::*;
use crate::record::RData;
use std::net::{Ipv4Addr, Ipv6Addr};

fn base_header() -> Header {
    Header {
        id: 0x1234,
        qr: true,
        opcode: Opcode::Query,
        authoritative: false,
        truncated: false,
        recursion_desired: true,
        recursion_available: true,
        authenticated_data: false,
        checking_disabled: false,
        rcode: Rcode::NoError,
    }
}

#[test]
fn dnssec_header_flags_round_trip_independently() {
    for (ad, cd, expected) in [
        (false, false, 0),
        (true, false, 0x20),
        (false, true, 0x10),
        (true, true, 0x30),
    ] {
        let mut header = base_header();
        header.authenticated_data = ad;
        header.checking_disabled = cd;
        let mut wire = Vec::new();
        encode_header(&header, (0, 0, 0, 0), &mut wire).unwrap();
        assert_eq!(wire[3] & 0x30, expected);
        let (decoded, ..) = decode_header(&wire, &mut 0).unwrap();
        assert_eq!(decoded.authenticated_data, ad);
        assert_eq!(decoded.checking_disabled, cd);
    }
}

fn round_trip(rdata: RData, rtype: RecordType) {
    let msg = Message {
        header: base_header(),
        questions: vec![Question {
            name: Name::from_ascii("example.com.").unwrap(),
            qtype: rtype,
            qclass: Class::In,
        }],
        answers: vec![ResourceRecord {
            name: Name::from_ascii("example.com.").unwrap(),
            rtype,
            class: Class::In,
            ttl: 300,
            rdata,
        }],
        authorities: vec![],
        additionals: vec![],
    };
    let bytes = msg.encode().unwrap();
    let mut storage = vec![0xa5; bytes.len() + 8];
    let len = msg.encode_into_slice(&mut storage).unwrap();
    assert_eq!(&storage[..len], bytes);
    assert_eq!(&storage[len..], &[0xa5; 8]);
    for capacity in 0..len {
        assert_eq!(
            msg.encode_into_slice(&mut storage[..capacity]),
            Err(Error::MessageTooLong)
        );
    }
    let decoded = Message::decode(&bytes).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn round_trips_a_record() {
    round_trip(RData::A(Ipv4Addr::new(93, 184, 216, 34)), RecordType::A);
}

#[test]
fn round_trips_aaaa_record() {
    round_trip(
        RData::Aaaa(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 0x8443)),
        RecordType::Aaaa,
    );
}

#[test]
fn round_trips_cname_record() {
    round_trip(
        RData::Cname(Name::from_ascii("target.example.com.").unwrap()),
        RecordType::Cname,
    );
}

#[test]
fn round_trips_ptr_record() {
    round_trip(
        RData::Ptr(Name::from_ascii("host.example.com.").unwrap()),
        RecordType::Ptr,
    );
}

#[test]
fn round_trips_ns_record() {
    round_trip(
        RData::Ns(Name::from_ascii("ns1.example.com.").unwrap()),
        RecordType::Ns,
    );
}

#[test]
fn round_trips_txt_record() {
    round_trip(
        RData::Txt(vec![b"v=spf1 -all".to_vec(), b"second".to_vec()]),
        RecordType::Txt,
    );
}

#[test]
fn round_trips_mx_record() {
    round_trip(
        RData::Mx {
            preference: 10,
            exchange: Name::from_ascii("mail.example.com.").unwrap(),
        },
        RecordType::Mx,
    );
}

#[test]
fn round_trips_soa_record() {
    round_trip(
        RData::Soa {
            mname: Name::from_ascii("ns1.example.com.").unwrap(),
            rname: Name::from_ascii("hostmaster.example.com.").unwrap(),
            serial: 2026080200,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
        },
        RecordType::Soa,
    );
}

#[test]
fn round_trips_unknown_record_type() {
    round_trip(
        RData::Unknown {
            rtype: 65280,
            data: vec![1, 2, 3, 4],
        },
        RecordType::Other(65280),
    );
}

#[test]
fn empty_sections_decode_without_error() {
    let msg = Message {
        header: base_header(),
        questions: vec![],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    };
    let bytes = msg.encode().unwrap();
    let decoded = Message::decode(&bytes).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn truncated_message_is_rejected() {
    let bytes = [0u8; 5];
    let err = Message::decode(&bytes).unwrap_err();
    assert_eq!(err, Error::Truncated { len: 5 });
}

#[test]
fn name_pointer_loop_is_rejected_promptly() {
    // Header claims 1 question; the question's name is a pointer to
    // itself at offset 12, which must be rejected, not followed.
    let mut bytes = vec![0u8; 12];
    bytes[5] = 1; // qdcount = 1
    bytes.push(0xC0);
    bytes.push(12);
    let err = Message::decode(&bytes).unwrap_err();
    assert_eq!(err, Error::BadNamePointer { offset: 12 });
}

#[test]
fn label_length_over_63_is_rejected_at_construction() {
    assert_eq!(
        Name::from_ascii(&"a".repeat(64)),
        Err(Error::LabelTooLong { offset: 0 })
    );
}

#[test]
fn reserved_length_byte_bit_pattern_is_rejected_on_decode() {
    // A length byte with top bits `01` or `10` set is neither a valid
    // label length (top bits `00`) nor a compression pointer (top
    // bits `11`) — RFC 1035 §4.1.4 reserves this pattern.
    let mut pos = 0;
    let buf = [0b0100_0000u8];
    let err = decode_name(&buf, &mut pos).unwrap_err();
    assert_eq!(err, Error::BadNamePointer { offset: 0 });
}

#[test]
fn rdlength_beyond_buffer_is_rejected() {
    let mut buf = Vec::new();
    encode_name(&Name::from_ascii("example.com.").unwrap(), &mut buf).unwrap();
    let mut pos = 0;
    // Claim a CNAME rdlength larger than any bytes actually present.
    let err = RData::decode(&buf, &mut pos, RecordType::Cname, 9999).unwrap_err();
    assert_eq!(err, Error::Truncated { len: buf.len() });
}

#[test]
fn name_over_255_bytes_is_rejected_at_construction() {
    let label = "a".repeat(63);
    let input = format!("{label}.{label}.{label}.{label}.{label}");
    assert_eq!(Name::from_ascii(&input), Err(Error::NameTooLong));
}

#[test]
fn name_is_case_insensitive() {
    let a = Name::from_ascii("EXAMPLE.com").unwrap();
    let b = Name::from_ascii("example.COM").unwrap();
    assert_eq!(a, b);
}

#[test]
fn from_ascii_rejects_empty_label() {
    assert_eq!(Name::from_ascii("a..b").unwrap_err(), Error::InvalidName);
    assert_eq!(Name::from_ascii(".a").unwrap_err(), Error::InvalidName);
}

#[test]
fn compact_name_preserves_wire_labels_and_suffix_boundaries() {
    let name = Name::from_ascii("API.Example.COM.").unwrap();
    assert_eq!(name.0.len(), name.wire_len());
    assert_eq!(
        name.labels().collect::<Vec<_>>(),
        [b"API".as_slice(), b"Example", b"COM"]
    );
    assert_eq!(name.label_count(), 3);
    assert!(name.ends_with(&Name::from_ascii("example.com").unwrap()));
    assert!(!name.ends_with(&Name::from_ascii("ample.com").unwrap()));
    assert!(name.ends_with(&Name::root()));
    let mut wire = Vec::new();
    encode_name(&name, &mut wire).unwrap();
    assert_eq!(wire.len(), name.wire_len());
    assert_eq!(wire.as_slice(), b"\x03API\x07Example\x03COM\x00");
    let mut pos = 0;
    let decoded = decode_name(&wire, &mut pos).unwrap();
    assert_eq!(pos, wire.len());
    assert_eq!(decoded.to_string(), "API.Example.COM.");
    assert_eq!(decoded.0, name.0);
}

#[test]
fn compact_name_supports_maximum_labels_and_binary_octets() {
    let text = ["a"; 127].join(".");
    let name = Name::from_ascii(&text).unwrap();
    assert_eq!(name.label_count(), 127);
    assert_eq!(name.wire_len(), 255);
    assert_eq!(name.0.len(), 255);
    assert_eq!(name.labels().count(), 127);
    assert!(Name::from_ascii(&format!("{text}.a")).is_err());
    let root = Name::root();
    assert!(root.0.is_empty());
    assert_eq!(root.wire_len(), 1);
    assert_eq!(root.labels().count(), 0);

    let wire = [4, b'A', 0, 0xff, b'.', 0];
    let mut pos = 0;
    let name = decode_name(&wire, &mut pos).unwrap();
    assert_eq!(name.labels().next(), Some(&wire[1..5]));
    let mut encoded = Vec::new();
    encode_name(&name, &mut encoded).unwrap();
    assert_eq!(encoded, wire);
}

#[test]
fn name_hash_and_equality_preserve_case_and_label_boundaries() {
    use std::collections::HashMap;
    use std::hash::{BuildHasher, RandomState};

    let original = Name::from_ascii("EXAMPLE.Com").unwrap();
    let lower = Name::from_ascii("example.com").unwrap();
    let state = RandomState::new();
    assert_eq!(state.hash_one(&original), state.hash_one(&lower));
    let mut names = HashMap::new();
    names.insert(original, 7);
    assert_eq!(names.get(&lower), Some(&7));
    assert_eq!(names.get(&Name::from_ascii("exam.plecom").unwrap()), None);
    assert_eq!(names.keys().next().unwrap().to_string(), "EXAMPLE.Com.");
    let a = decode_name(&[1, 0xff, 0], &mut 0).unwrap();
    let b = decode_name(&[1, 0xfe, 0], &mut 0).unwrap();
    assert_ne!(a, b);
    assert_ne!(Name::root(), lower);
}

#[test]
fn huge_section_counts_in_a_short_header_are_rejected() {
    for offset in [4, 6, 8, 10] {
        let mut wire = [0; 12];
        wire[offset..offset + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(
            Message::decode(&wire),
            Err(Error::Truncated { len: wire.len() })
        );
    }
}

#[test]
fn backward_pointer_with_a_label_cycle_is_bounded() {
    // The pointer is backward, but the label leads back to the pointer.
    // Expansion must stop at the DNS name-length bound.
    let wire = [1, b'a', 0xc0, 0];
    let mut pos = 0;
    assert_eq!(decode_name(&wire, &mut pos), Err(Error::NameTooLong));
    assert_eq!(pos, 0);
}

#[test]
fn append_encoding_preserves_prefix_and_uses_per_message_length() {
    let message = Message {
        header: base_header(),
        questions: vec![],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    };
    let mut wire = vec![0x5a; usize::from(u16::MAX)];
    let start = wire.len();
    message.encode_into(&mut wire).unwrap();
    assert!(wire[..start].iter().all(|byte| *byte == 0x5a));
    assert_eq!(Message::decode(&wire[start..]).unwrap(), message);
}

#[test]
fn append_encoding_rolls_back_partial_writes_on_error() {
    let mut message = Message {
        header: base_header(),
        questions: vec![],
        answers: vec![ResourceRecord {
            name: Name::root(),
            rtype: RecordType::A,
            class: Class::In,
            ttl: 30,
            rdata: RData::Aaaa(Ipv6Addr::LOCALHOST),
        }],
        authorities: vec![],
        additionals: vec![],
    };
    let mut wire = vec![1, 2, 3];
    assert!(message.encode_into(&mut wire).is_err());
    assert_eq!(wire, [1, 2, 3]);
    message.answers[0].rtype = RecordType::Other(65000);
    message.answers[0].rdata = RData::Unknown {
        rtype: 65000,
        data: vec![0; usize::from(u16::MAX)],
    };
    assert_eq!(message.encode_into(&mut wire), Err(Error::MessageTooLong));
    assert_eq!(wire, [1, 2, 3]);
}

#[test]
fn deterministic_malformed_wire_corpus_never_panics() {
    // This deliberately small, fixed corpus covers every DNS-name length
    // prefix class and every message length up to a header plus one
    // question. It is a fuzz-style safety invariant, not a claim that
    // arbitrary trailing bytes must be rejected when section counts are
    // zero.
    for len in 0..=18 {
        for byte in [0x00, 0x01, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xff] {
            let wire = vec![byte; len];
            let decoded = std::panic::catch_unwind(|| Message::decode(&wire));
            assert!(
                decoded.is_ok(),
                "decoder panicked for len={len}, byte={byte:#04x}"
            );
        }
    }
}

#[test]
fn compression_pointer_consumes_only_its_two_wire_bytes() {
    // For every earlier pointer target in this bounded corpus, decoding a
    // compressed root name succeeds and leaves the caller positioned
    // immediately after the pointer rather than after its target.
    for pointer in 0..64usize {
        let cur = pointer + 1;
        let mut wire = vec![0; cur + 2];
        wire[cur] = 0xc0 | (((pointer >> 8) & 0x3f) as u8);
        wire[cur + 1] = pointer as u8;
        let mut pos = cur;

        assert_eq!(decode_name(&wire, &mut pos).unwrap(), Name::root());
        assert_eq!(pos, cur + 2, "pointer target {pointer}");
    }
}

#[test]
fn slice_encoder_enforces_maximum_wire_length() {
    let mut message = Message {
        header: base_header(),
        questions: vec![],
        answers: vec![ResourceRecord {
            name: Name::root(),
            rtype: RecordType::Other(65000),
            class: Class::In,
            ttl: 30,
            rdata: RData::Unknown {
                rtype: 65000,
                data: vec![7; usize::from(u16::MAX) - 23],
            },
        }],
        authorities: vec![],
        additionals: vec![],
    };
    let mut storage = vec![0xa5; usize::from(u16::MAX) + 1];
    let length = message.encode_into_slice(&mut storage).unwrap();
    assert_eq!(length, usize::from(u16::MAX));
    assert_eq!(&storage[..length], message.encode().unwrap());
    assert_eq!(storage[length], 0xa5);
    if let RData::Unknown { data, .. } = &mut message.answers[0].rdata {
        data.push(7);
    }
    assert_eq!(
        message.encode_into_slice(&mut storage),
        Err(Error::MessageTooLong)
    );
}

#[test]
fn slice_encoder_preserves_validation_errors() {
    let message = Message {
        header: base_header(),
        questions: vec![],
        answers: vec![ResourceRecord {
            name: Name::root(),
            rtype: RecordType::A,
            class: Class::In,
            ttl: 30,
            rdata: RData::Aaaa(Ipv6Addr::LOCALHOST),
        }],
        authorities: vec![],
        additionals: vec![],
    };
    let mut storage = [0; 128];
    assert_eq!(
        message.encode_into_slice(&mut storage).unwrap_err(),
        message.encode().unwrap_err()
    );
}
