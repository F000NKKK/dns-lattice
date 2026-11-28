//! NSEC wire data and canonical DNS-name intervals.
//!
//! These helpers do not authenticate NSEC records or establish absence of a
//! name or type. Callers must verify signatures, zone authority, delegation
//! and wildcard proofs before treating an NSEC record as evidence.

use std::cmp::Ordering;

use crate::Name;

/// An NSEC RDATA view. The next name is owned; bitmap bytes are borrowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec<'a> {
    next: Name,
    bitmap: &'a [u8],
}

impl<'a> Nsec<'a> {
    /// Parses an uncompressed NSEC next name and strictly ordered type
    /// bitmap windows. Rejects truncated names, compressed names, empty or
    /// oversized windows, duplicate/out-of-order windows and trailing zeros.
    /// Parsing alone does not authenticate the record.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() > usize::from(u16::MAX) {
            return None;
        }
        let mut cursor = 0usize;
        loop {
            let length = usize::from(*data.get(cursor)?);
            if length > 63 {
                return None;
            }
            cursor += 1;
            if length == 0 {
                break;
            }
            cursor = cursor.checked_add(length)?;
            if cursor > data.len() {
                return None;
            }
        }
        let mut name_pos = 0;
        let next = crate::message::decode_name(data, &mut name_pos).ok()?;
        debug_assert_eq!(cursor, name_pos);
        let bitmap = data.get(cursor..)?;
        if bitmap.is_empty() {
            return None;
        }
        let mut offset = 0;
        let mut previous = None;
        while offset < bitmap.len() {
            let window = *bitmap.get(offset)?;
            let length = usize::from(*bitmap.get(offset + 1)?);
            if !(1..=32).contains(&length) || previous.is_some_and(|last| window <= last) {
                return None;
            }
            let end = offset.checked_add(2 + length)?;
            let bytes = bitmap.get(offset + 2..end)?;
            if bytes.last().copied() == Some(0) {
                return None;
            }
            previous = Some(window);
            offset = end;
        }
        Some(Self { next, bitmap })
    }

    /// Returns the next owner name in the NSEC chain.
    pub fn next_name(&self) -> &Name {
        &self.next
    }

    /// Whether the record's bitmap contains the numeric RR type.
    pub fn contains_type(&self, rtype: u16) -> bool {
        let target = (rtype >> 8) as u8;
        let low = usize::from(rtype & 255);
        let mut offset = 0;
        while offset < self.bitmap.len() {
            let window = self.bitmap[offset];
            let length = usize::from(self.bitmap[offset + 1]);
            if window == target {
                return self.bitmap[offset + 2..offset + 2 + length]
                    .get(low / 8)
                    .is_some_and(|byte| byte & (0x80 >> (low % 8)) != 0);
            }
            if window > target {
                return false;
            }
            offset += 2 + length;
        }
        false
    }

    /// Tests the open canonical interval from `owner` to the next name,
    /// including a chain that wraps around the zone apex. `owner` and `name`
    /// must be in the correct zone; callers must establish zone authority.
    /// This is an ordering test, not a proof of nonexistence.
    pub fn covers_name(&self, owner: &Name, name: &Name) -> bool {
        let owner_next = canonical_cmp(owner, &self.next);
        let owner_name = canonical_cmp(owner, name);
        let name_next = canonical_cmp(name, &self.next);
        match owner_next {
            Ordering::Less => owner_name == Ordering::Less && name_next == Ordering::Less,
            Ordering::Greater => owner_name == Ordering::Less || name_next == Ordering::Less,
            Ordering::Equal => owner_name != Ordering::Equal,
        }
    }
}

/// Compares names in RFC 4034 canonical DNS order, case-insensitively.
pub fn canonical_cmp(left: &Name, right: &Name) -> Ordering {
    let left: Vec<_> = left.labels().collect();
    let right: Vec<_> = right.labels().collect();
    for (a, b) in left.iter().rev().zip(right.iter().rev()) {
        let order = a
            .iter()
            .map(u8::to_ascii_lowercase)
            .cmp(b.iter().map(u8::to_ascii_lowercase));
        if order != Ordering::Equal {
            return order;
        }
    }
    left.len().cmp(&right.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bitmap_and_checks_low_and_high_types() {
        // next = Z.example; types A(1), NS(2), RRSIG(46), and 257.
        let data = [
            1, b'Z', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 6, 0x60, 0, 0, 0, 0, 0x02,
            1, 1, 0x40,
        ];
        let nsec = Nsec::parse(&data).unwrap();
        assert_eq!(*nsec.next_name(), Name::from_ascii("z.example").unwrap());
        for code in [1, 2, 46, 257] {
            assert!(nsec.contains_type(code));
        }
        for code in [0, 3, 43, 48, 256, 258, 65535] {
            assert!(!nsec.contains_type(code));
        }
    }

    #[test]
    fn rejects_malformed_name_and_bitmap_windows() {
        for bytes in [
            &[][..],
            &[0][..],
            &[0xc0, 0, 0, 1, 1][..],
            &[0, 0, 0][..],
            &[0, 0, 33, 1][..],
            &[0, 0, 2, 1][..],
            &[0, 0, 1, 0][..],
            &[0, 1, 1, 1, 1, 1, 1][..],
            &[0, 2, 1, 1, 1, 1, 1][..],
        ] {
            assert!(Nsec::parse(bytes).is_none(), "{bytes:?}");
        }
        assert!(Nsec::parse(&vec![0; 65536]).is_none());
    }

    #[test]
    fn canonical_order_and_open_intervals_cover_wrap_and_equal_names() {
        let n = |s| Name::from_ascii(s).unwrap();
        let names = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "Z.a.example",
            "zABC.a.EXAMPLE",
            "z.example",
        ];
        for pair in names.windows(2) {
            assert_eq!(canonical_cmp(&n(pair[0]), &n(pair[1])), Ordering::Less);
        }
        assert_eq!(
            canonical_cmp(&n("A.Example"), &n("a.example")),
            Ordering::Equal
        );
        let normal = Nsec::parse(&[
            1, b'z', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0x40,
        ])
        .unwrap();
        assert!(normal.covers_name(&n("a.example"), &n("m.example")));
        assert!(!normal.covers_name(&n("a.example"), &n("z.example")));
        assert!(!normal.covers_name(&n("a.example"), &n("a.example")));
        assert!(normal.covers_name(&n("zz.example"), &n("a.example")));
        assert!(!normal.covers_name(&n("zz.example"), &n("z.example")));
        assert!(normal.covers_name(&n("z.example"), &n("a.example")));
        assert!(!normal.covers_name(&n("z.example"), &n("Z.example")));
    }
}
