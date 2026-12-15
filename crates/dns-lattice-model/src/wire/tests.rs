use super::*;
use crate::{Message, Name};

fn packet() -> Vec<u8> {
    vec![
        0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1,
        1, b'a', 0, 0, 1, 0, 1,
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1,
        0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0,
    ]
}

#[test]
fn view_borrows_every_payload_and_compressed_label() {
    let packet = packet();
    let view = MessageRef::parse(&packet).unwrap();
    let owned = Message::decode(&packet).unwrap();
    assert_eq!(view.header(), &owned.header);
    assert_eq!(view.bytes().as_ptr(), packet.as_ptr());
    let question = view.questions().next().unwrap();
    assert!(question.name.matches(&Name::from_ascii("A").unwrap()));
    assert_eq!(
        question.name.labels().next().unwrap().as_ptr(),
        packet[13..].as_ptr()
    );
    let answer = view.answers().next().unwrap();
    assert_eq!(answer.name.wire_bytes(), &[0xc0, 12]);
    assert_eq!(
        answer.name.labels().next().unwrap().as_ptr(),
        packet[13..].as_ptr()
    );
    assert_eq!(answer.rdata(), &[192, 0, 2, 1]);
    assert_eq!(
        answer.rdata().as_ptr(),
        packet[answer.rdata_offset()..].as_ptr()
    );
    assert_eq!(answer.packet().as_ptr(), packet.as_ptr());
    assert_eq!(answer.ttl, 60);
    assert_eq!(view.authorities().len(), 0);
    assert_eq!(
        view.additionals().next().unwrap().rtype,
        RecordType::Other(41)
    );
}

#[test]
fn structural_parser_rejects_truncation_and_invalid_names() {
    let mut packet = packet();
    for end in 0..packet.len() {
        assert!(MessageRef::parse(&packet[..end]).is_err());
    }
    packet[20] = 19; // compression pointer targets itself
    assert!(matches!(
        MessageRef::parse(&packet),
        Err(Error::BadNamePointer { offset: 19 })
    ));
}

#[test]
fn rdata_is_explicitly_structural_not_typed_validation() {
    let mut packet = packet();
    packet[21] = 0;
    packet[22] = 28; // AAAA with only four bytes
    let view = MessageRef::parse(&packet).unwrap();
    assert_eq!(view.answers().next().unwrap().rdata().len(), 4);
    assert!(Message::decode(&packet).is_err());
}
