use super::*;
use crate::message::{
    Header, Message, Opcode, Question, Rcode, ResourceRecord, write_u16, write_u32,
};

fn single(rtype: RecordType, rdata: RData) -> Message {
    let message = Message {
        header: Header {
            id: 7,
            qr: true,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: true,
            authenticated_data: false,
            checking_disabled: false,
            rcode: Rcode::NoError,
        },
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
    // Exercise both destinations for every typed-record fixture, including
    // invalid RDATA. A sufficiently large destination preserves validation.
    let mut storage = vec![0xa5; usize::from(u16::MAX)];
    match message.encode() {
        Ok(expected) => {
            let len = message.encode_into_slice(&mut storage).unwrap();
            assert_eq!(&storage[..len], expected);
            assert!(storage[len..].iter().all(|&byte| byte == 0xa5));
        }
        Err(error) => {
            assert_eq!(message.encode_into_slice(&mut storage), Err(error));
        }
    }
    message
}

fn svcb(priority: u16, target: &str, params: Vec<SvcParam>) -> RData {
    RData::Svcb(SvcbRdata::new(
        priority,
        Name::from_ascii(target).unwrap(),
        params,
    ))
}

/// Builds the SVCB/HTTPS RDATA bytes for `name` and `params` without the
/// `RData` type, so tests can mutate single octets.
fn raw_svcb_rdata(priority: u16, name: &Name, params: &[SvcParam]) -> Vec<u8> {
    let mut rdata = Vec::new();
    write_u16(&mut rdata, priority);
    encode_name(name, &mut rdata).unwrap();
    for param in params {
        write_u16(&mut rdata, param.key());
        write_u16(&mut rdata, param.value().len() as u16);
        rdata.extend_from_slice(param.value());
    }
    rdata
}

/// Builds a complete single-answer message whose answer RDATA is the raw
/// `rdata` bytes, so RDLENGTH and compression behaviour match a real
/// packet as decoded from the wire.
fn raw_answer_message(rtype: RecordType, rdata: &[u8]) -> Vec<u8> {
    const OWNER: usize = 12;
    let mut buf = vec![0u8; 12];
    // Question: "www.example.com." IN <rtype>.
    encode_name(&Name::from_ascii("www.example.com.").unwrap(), &mut buf).unwrap();
    write_u16(&mut buf, rtype.to_u16());
    write_u16(&mut buf, 1);
    // Answer: owner is a compression pointer back to the question name.
    buf.extend_from_slice(&[0xC0, OWNER as u8]);
    write_u16(&mut buf, rtype.to_u16());
    write_u16(&mut buf, 1);
    write_u32(&mut buf, 300);
    write_u16(&mut buf, rdata.len() as u16);
    buf.extend_from_slice(rdata);
    buf[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    buf
}

#[test]
fn record_type_maps_named_variants_to_wire_values() {
    for (value, rtype) in [
        (52, RecordType::Tlsa),
        (64, RecordType::Svcb),
        (65, RecordType::Https),
        (257, RecordType::Caa),
    ] {
        assert_eq!(RecordType::from_u16(value), rtype);
        assert_eq!(rtype.to_u16(), value);
    }
    // Unassigned values stay opaque.
    assert_eq!(RecordType::from_u16(63), RecordType::Other(63));
}

#[test]
fn svcb_and_https_round_trip_with_unknown_keys_byte_exact() {
    // Key 65535 is unknown; its value bytes must survive untouched.
    let params = vec![
        SvcParam::new(1, b"\x02h2".to_vec()),
        SvcParam::new(4, vec![192, 0, 2, 1]),
        SvcParam::new(65535, vec![0xde, 0xad, 0xbe, 0xef]),
    ];
    for rdata in [
        svcb(1, "svc.example.com.", params.clone()),
        RData::Https(SvcbRdata::new(
            0,
            Name::from_ascii("alias.example.com.").unwrap(),
            vec![],
        )),
    ] {
        let rtype = rdata.record_type();
        let message = single(rtype, rdata.clone());
        let decoded = Message::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(decoded.answers[0].rdata, rdata);
    }
}

#[test]
fn root_target_and_alias_mode_round_trip() {
    let rdata = RData::Https(SvcbRdata::new(0, Name::root(), vec![]));
    let message = single(RecordType::Https, rdata.clone());
    let decoded = Message::decode(&message.encode().unwrap()).unwrap();
    assert_eq!(decoded.answers[0].rdata, rdata);
}

#[test]
fn caa_round_trips_flags_tag_and_value() {
    for (flags, tag, value) in [
        (0u8, b"issue".to_vec(), b"ca.example.net".to_vec()),
        (128, b"issuewild".to_vec(), b";".to_vec()),
        (0, b"iodef".to_vec(), vec![]),
    ] {
        let rdata = RData::Caa(CaaRdata::new(flags, tag, value));
        let message = single(RecordType::Caa, rdata.clone());
        let decoded = Message::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(decoded.answers[0].rdata, rdata);
    }
}

#[test]
fn caa_rejects_invalid_tags() {
    for tag in [vec![], vec![b'a'; 16], b"is-sue".to_vec()] {
        let rdata = RData::Caa(CaaRdata::new(0, tag, vec![]));
        let message = single(RecordType::Caa, rdata);
        assert_eq!(
            message.encode().unwrap_err(),
            Error::InvalidRData { rtype: 257 }
        );
    }
}

#[test]
fn tlsa_round_trips_unassigned_selector_values() {
    let rdata = RData::Tlsa(TlsaRdata::new(3, 1, 2, vec![0xaa; 32]));
    let message = single(RecordType::Tlsa, rdata.clone());
    let decoded = Message::decode(&message.encode().unwrap()).unwrap();
    assert_eq!(decoded.answers[0].rdata, rdata);

    // Unassigned usage/selector/matching values are kept, not rejected.
    let odd = RData::Tlsa(TlsaRdata::new(200, 9, 9, vec![1]));
    let message = single(RecordType::Tlsa, odd.clone());
    let decoded = Message::decode(&message.encode().unwrap()).unwrap();
    assert_eq!(decoded.answers[0].rdata, odd);
}

#[test]
fn tlsa_shorter_than_three_octets_is_rejected() {
    let mut buf = Vec::new();
    encode_name(&Name::from_ascii("example.com.").unwrap(), &mut buf).unwrap();
    let mut pos = 0;
    let err = RData::decode(&buf, &mut pos, RecordType::Tlsa, 2).unwrap_err();
    assert!(matches!(
        err,
        Error::Truncated { .. } | Error::RDataLengthMismatch { .. }
    ));
}

#[test]
fn svcb_rejects_out_of_order_or_duplicate_keys_on_decode() {
    // Build an SVCB record by hand with keys 4 then 1 (not increasing).
    let mut rdata = Vec::new();
    write_u16(&mut rdata, 1);
    encode_name(&Name::from_ascii("svc.example.com.").unwrap(), &mut rdata).unwrap();
    for key in [4u16, 1] {
        write_u16(&mut rdata, key);
        write_u16(&mut rdata, 0);
    }
    let mut pos = 0;
    let err = RData::decode(&rdata, &mut pos, RecordType::Svcb, rdata.len()).unwrap_err();
    assert_eq!(err, Error::InvalidRData { rtype: 64 });
}

#[test]
fn svcb_rejects_out_of_order_keys_on_encode() {
    let rdata = svcb(
        1,
        "svc.example.com.",
        vec![SvcParam::new(4, vec![]), SvcParam::new(1, vec![])],
    );
    let message = single(RecordType::Svcb, rdata);
    assert_eq!(
        message.encode().unwrap_err(),
        Error::InvalidRData { rtype: 64 }
    );
}

#[test]
fn svcb_truncated_parameter_value_is_rejected() {
    let mut rdata = Vec::new();
    write_u16(&mut rdata, 1);
    encode_name(&Name::from_ascii("svc.example.com.").unwrap(), &mut rdata).unwrap();
    write_u16(&mut rdata, 1);
    write_u16(&mut rdata, 10); // claims 10 value bytes, provides none
    let mut pos = 0;
    let err = RData::decode(&rdata, &mut pos, RecordType::Svcb, rdata.len()).unwrap_err();
    assert!(matches!(err, Error::RDataLengthMismatch { .. }));
}

#[test]
fn svcb_compressed_target_is_rejected() {
    // RFC 9460 §2.2: a TargetName must not be compressed. A leading
    // pointer and a pointer after real labels must both fail, for both
    // the SVCB (64) and HTTPS (65) wire types, and the error must name the
    // record's actual RTYPE.
    for (rtype, wire) in [(RecordType::Svcb, 64u16), (RecordType::Https, 65)] {
        let leading = [0, 1, 0xC0, 12];
        let after_label = [0, 1, 0x04, b'b', b'l', b'o', b'g', 0xC0, 12];
        for rdata in [&leading[..], &after_label[..]] {
            let err = Message::decode(&raw_answer_message(rtype, rdata)).unwrap_err();
            assert_eq!(err, Error::InvalidRData { rtype: wire });
        }
    }
}

#[test]
fn svcb_invalid_rdata_reports_the_actual_rtype() {
    let target = Name::from_ascii("svc.example.com.").unwrap();
    let bad_order = [SvcParam::new(4, vec![]), SvcParam::new(1, vec![])];
    let out_of_order = raw_svcb_rdata(1, &target, &bad_order);
    let mut truncated_value = raw_svcb_rdata(1, &target, &[]);
    write_u16(&mut truncated_value, 1);
    write_u16(&mut truncated_value, 10); // claims 10 value bytes, provides none
    for (record_type, wire) in [(RecordType::Svcb, 64u16), (RecordType::Https, 65)] {
        // Structurally invalid SvcParams report the record's own RTYPE.
        let err = Message::decode(&raw_answer_message(record_type, &out_of_order)).unwrap_err();
        assert_eq!(err, Error::InvalidRData { rtype: wire });
        // A truncated value is a length error, not an RTYPE-specific one.
        let err =
            Message::decode(&raw_answer_message(record_type, &truncated_value)).unwrap_err();
        assert!(matches!(err, Error::RDataLengthMismatch { .. }));
        // Encoding an out-of-order HTTPS record reports 65, not 64.
        let message = single(
            record_type,
            match record_type {
                RecordType::Svcb => svcb(1, "svc.example.com.", bad_order.to_vec()),
                _ => RData::Https(SvcbRdata::new(
                    1,
                    Name::from_ascii("svc.example.com.").unwrap(),
                    bad_order.to_vec(),
                )),
            },
        );
        assert_eq!(
            message.encode().unwrap_err(),
            Error::InvalidRData { rtype: wire }
        );
    }
}

#[test]
fn svcb_svcparam_reads_are_bounded_by_rdlength() {
    let target = Name::from_ascii("svc.example.com.").unwrap();
    let header = raw_svcb_rdata(1, &target, &[]);
    let cases: [&[u8]; 3] = [
        &[0x00],                               // half a key
        &[0x00, 0x01, 0x00],                   // key then half a length
        &[0x00, 0x01, 0x00, 0x10, 0xaa, 0xbb], // value length past RDLENGTH
    ];
    for extra in cases {
        let mut rdata = header.clone();
        rdata.extend_from_slice(extra);
        for record_type in [RecordType::Svcb, RecordType::Https] {
            let err = Message::decode(&raw_answer_message(record_type, &rdata)).unwrap_err();
            assert!(matches!(err, Error::RDataLengthMismatch { .. }), "{err:?}");
        }
    }
    // A TargetName whose label runs past RDLENGTH is likewise rejected.
    let mut rdata = vec![0, 1, 0x04, b's', b'v', b'c'];
    for record_type in [RecordType::Svcb, RecordType::Https] {
        let err = Message::decode(&raw_answer_message(record_type, &rdata)).unwrap_err();
        assert!(matches!(err, Error::RDataLengthMismatch { .. }), "{err:?}");
    }
    // A complete, in-bounds SvcParam still decodes.
    rdata.clear();
    rdata.extend_from_slice(&raw_svcb_rdata(1, &target, &[SvcParam::new(1, vec![])]));
    assert!(Message::decode(&raw_answer_message(RecordType::Https, &rdata)).is_ok());
}

#[test]
fn svcb_param_lookup_returns_matching_parameter_only() {
    let rdata = SvcbRdata::new(
        1,
        Name::from_ascii("svc.example.com.").unwrap(),
        vec![
            SvcParam::new(1, b"\x02h2".to_vec()),
            SvcParam::new(4, vec![192, 0, 2, 1]),
            SvcParam::new(65535, vec![0xde, 0xad]),
        ],
    );
    assert_eq!(rdata.param(1).map(SvcParam::value), Some(&b"\x02h2"[..]));
    assert_eq!(rdata.param(4).map(SvcParam::key), Some(4));
    // Unknown keys are found by their raw number.
    assert_eq!(
        rdata.param(65535).map(SvcParam::value),
        Some(&[0xde, 0xad][..])
    );
    assert!(rdata.param(3).is_none());
    assert!(SvcbRdata::new(0, Name::root(), vec![]).param(1).is_none());
}

#[test]
fn decode_never_panics_on_short_typed_rdata() {
    for rtype in [
        RecordType::Svcb,
        RecordType::Https,
        RecordType::Caa,
        RecordType::Tlsa,
    ] {
        for len in 0..=4usize {
            let buf = vec![0xffu8; len];
            let mut pos = 0;
            let _ = RData::decode(&buf, &mut pos, rtype, len);
        }
    }
}

#[test]
fn rtype_and_rdata_mismatch_is_rejected_on_encode() {
    let message = Message {
        header: single(RecordType::A, RData::A(std::net::Ipv4Addr::LOCALHOST)).header,
        questions: vec![],
        answers: vec![ResourceRecord {
            name: Name::from_ascii("example.com.").unwrap(),
            rtype: RecordType::Caa,
            class: Class::In,
            ttl: 1,
            rdata: RData::A(std::net::Ipv4Addr::LOCALHOST),
        }],
        authorities: vec![],
        additionals: vec![],
    };
    assert_eq!(
        message.encode().unwrap_err(),
        Error::InvalidRData { rtype: 257 }
    );
}

#[test]
fn unknown_rtype_is_still_opaque_and_byte_exact() {
    let rdata = RData::Unknown {
        rtype: 99,
        data: vec![1, 2, 3, 4, 5],
    };
    let message = single(RecordType::Other(99), rdata.clone());
    let decoded = Message::decode(&message.encode().unwrap()).unwrap();
    assert_eq!(decoded.answers[0].rdata, rdata);
}
