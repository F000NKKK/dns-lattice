//! Strict DNAME target decoding for canonical form and alias synthesis.
//!
//! DNAME (type 39) remains `RData::Unknown` in the message model. RFC 6672
//! §2.2 forbids name compression in its target, and RFC 4034 §6.2 requires the
//! target to be lowercased in canonical form. A hostile or non-canonical
//! encoding here could otherwise authenticate a signature over a different
//! name than the one a resolver would substitute, so parsing is deliberately
//! strict: an uncompressed, well-formed, single domain name that consumes the
//! whole RDATA, with no empty interior labels.

use crate::Name;

/// A validated, owned DNAME target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnameTarget {
    name: Name,
}

impl DnameTarget {
    /// The decoded target name, preserving its wire case.
    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    /// Parses DNAME RDATA as exactly one uncompressed domain name.
    ///
    /// Returns `None` for compression pointers, label lengths above 63,
    /// truncation, trailing bytes after the name, an oversized total name, or
    /// a name with an empty interior label other than the root terminator.
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        if data.len() > 255 {
            return None;
        }
        let mut labels = Vec::new();
        let mut total = 1usize;
        let mut cursor = 0usize;
        loop {
            let length = usize::from(*data.get(cursor)?);
            cursor += 1;
            if length == 0 {
                break;
            }
            if length > 63 || length & 0xc0 != 0 {
                return None;
            }
            let label = data.get(cursor..cursor.checked_add(length)?)?;
            total += length + 1;
            if total > 255 {
                return None;
            }
            labels.push(label);
            cursor += length;
        }
        if cursor != data.len() {
            return None;
        }
        Some(Self {
            name: Name::from_labels(labels).ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_labels_preserve_binary_data_and_case() {
        let wire = [3, b'A', b'.', 0xff, 2, b'B', b'c', 0];
        let target = DnameTarget::parse(&wire).unwrap();
        let name = target.name();
        let labels: Vec<&[u8]> = name.labels().collect();
        assert_eq!(labels, [b"A.\xff".as_slice(), b"Bc".as_slice()]);
        assert_eq!(name.wire_len(), wire.len());

        let suffix = name.suffix(1);
        assert_eq!(suffix.labels().next(), Some(b"Bc".as_slice()));
        assert!(name.suffix(2).is_root());
        assert!(name.suffix(usize::MAX).is_root());
        let mut encoded = Vec::new();
        crate::message::encode_name(name, &mut encoded).unwrap();
        assert_eq!(encoded, wire);
    }

    #[test]
    fn checked_labels_reject_invalid_lengths_and_overlong_wildcards() {
        let full = [b'a'; 63];
        let last = [b'b'; 61];
        let name = Name::from_labels([
            full.as_slice(),
            full.as_slice(),
            full.as_slice(),
            last.as_slice(),
        ])
        .unwrap();
        assert_eq!(name.wire_len(), 255);
        assert!(
            Name::from_labels(std::iter::once(b"*".as_slice()).chain(name.labels())).is_err()
        );
        assert!(Name::from_labels([b"".as_slice()]).is_err());
        assert!(Name::from_labels([[0; 64].as_slice()]).is_err());
        assert!(DnameTarget::parse(&[0xc0, 0]).is_none());
        assert!(DnameTarget::parse(&[0, 1]).is_none());
        assert!(DnameTarget::parse(&[2, b'a', 0]).is_none());
    }
}
