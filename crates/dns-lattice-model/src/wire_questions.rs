//! Allocation-free rejection filter for wire-format DNS questions.

use crate::{Class, Message, Name, RecordType};

// Compare an expanded wire name directly against borrowed model labels.
// Backward-only pointers plus a finite expected label iterator bound the
// traversal, including cycles that contain ordinary labels.
fn matches_name(data: &[u8], position: &mut usize, expected: &Name) -> bool {
    let mut cursor = *position;
    let mut end = None;
    let mut labels = expected.labels();
    loop {
        let Some(&length) = data.get(cursor) else {
            return false;
        };
        match length {
            0 => {
                *position = end.unwrap_or(cursor + 1);
                return labels.next().is_none();
            }
            0xc0..=0xff => {
                let Some(&low) = data.get(cursor + 1) else {
                    return false;
                };
                let pointer = (usize::from(length & 0x3f) << 8) | usize::from(low);
                if pointer >= cursor {
                    return false;
                }
                end.get_or_insert(cursor + 2);
                cursor = pointer;
            }
            1..=63 => {
                let start = cursor + 1;
                let next = start + usize::from(length);
                let Some(label) = data.get(start..next) else {
                    return false;
                };
                if !labels
                    .next()
                    .is_some_and(|expected| expected.eq_ignore_ascii_case(label))
                {
                    return false;
                }
                cursor = next;
            }
            _ => return false,
        }
    }
}

impl Message {
    /// Checks the wire question section against this message without allocating
    /// decoded names or records. Accepts case-insensitive compressed names.
    ///
    /// This is a rejection filter only; it does not validate the rest of the
    /// packet, its transaction ID or its response flag.
    pub fn matches_wire_questions(&self, data: &[u8]) -> bool {
        if data.len() < 12
            || usize::from(u16::from_be_bytes([data[4], data[5]])) != self.questions.len()
        {
            return false;
        }
        let mut position = 12;
        for question in &self.questions {
            if !matches_name(data, &mut position, &question.name) {
                return false;
            }
            let Some(fields) = data.get(position..position + 4) else {
                return false;
            };
            if RecordType::from_u16(u16::from_be_bytes([fields[0], fields[1]]))
                != question.qtype
                || Class::from_u16(u16::from_be_bytes([fields[2], fields[3]]))
                    != Ok(question.qclass)
            {
                return false;
            }
            position += 4;
        }
        true
    }
}
