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
        if data.len() > usize::from(u16::MAX) {
            return None;
        }
        let mut labels: Vec<Vec<u8>> = Vec::new();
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
            labels.push(label.to_vec());
            cursor += length;
        }
        if cursor != data.len() {
            return None;
        }
        Some(Self { name: Name(labels) })
    }
}
