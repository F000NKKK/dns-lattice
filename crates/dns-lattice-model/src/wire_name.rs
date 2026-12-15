//! Borrowed names, including compression pointers into the original packet.

use dns_lattice_core::{Error, Result};

use crate::Name;

pub(crate) struct NameCursor<'a> {
    packet: &'a [u8],
    cursor: usize,
    end: Option<usize>,
    expanded: usize,
    done: bool,
}

impl<'a> NameCursor<'a> {
    pub(crate) fn new(packet: &'a [u8], offset: usize) -> Self {
        Self {
            packet,
            cursor: offset,
            end: None,
            expanded: 1,
            done: false,
        }
    }

    pub(crate) fn next_label(&mut self) -> Result<Option<&'a [u8]>> {
        if self.done {
            return Ok(None);
        }
        let len = self.packet.len();
        let truncated = || Error::Truncated { len };
        loop {
            let at = self.cursor;
            let length = *self.packet.get(at).ok_or_else(truncated)?;
            match length {
                0 => {
                    self.end.get_or_insert(at + 1);
                    self.done = true;
                    return Ok(None);
                }
                0xc0..=0xff => {
                    let low = *self.packet.get(at + 1).ok_or_else(truncated)?;
                    let target = (usize::from(length & 0x3f) << 8) | usize::from(low);
                    if target >= at {
                        return Err(Error::BadNamePointer { offset: at });
                    }
                    self.end.get_or_insert(at + 2);
                    self.cursor = target;
                }
                1..=63 => {
                    let start = at + 1;
                    let end = start + usize::from(length);
                    let label = self.packet.get(start..end).ok_or_else(truncated)?;
                    self.expanded += 1 + label.len();
                    if self.expanded > 255 {
                        return Err(Error::NameTooLong);
                    }
                    self.cursor = end;
                    return Ok(Some(label));
                }
                _ => return Err(Error::BadNamePointer { offset: at }),
            }
        }
    }

    // Only read after traversal has reached the root terminator.
    pub(crate) fn end(&self) -> usize {
        self.end.expect("completed name traversal")
    }
}

/// A validated DNS name borrowing its original packet, not an expanded copy.
#[derive(Debug)]
pub struct NameRef<'a> {
    packet: &'a [u8],
    offset: usize,
    end: usize,
}

impl<'a> NameRef<'a> {
    /// Validates a name at the given packet offset and advances the position
    /// past its encoded bytes (not past any compression target).
    pub fn parse(packet: &'a [u8], position: &mut usize) -> Result<Self> {
        let offset = *position;
        let mut cursor = NameCursor::new(packet, offset);
        while cursor.next_label()?.is_some() {}
        *position = cursor.end();
        Ok(Self {
            packet,
            offset,
            end: *position,
        })
    }

    /// The encoded name bytes, including any terminal compression pointer.
    pub fn wire_bytes(&self) -> &'a [u8] {
        &self.packet[self.offset..self.end]
    }

    /// Expanded labels borrowed directly from the packet, in DNS order.
    pub fn labels(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut cursor = NameCursor::new(self.packet, self.offset);
        std::iter::from_fn(move || cursor.next_label().expect("validated immutable name"))
    }

    /// Compares the expanded labels case-insensitively without allocating.
    pub fn matches(&self, name: &Name) -> bool {
        let mut actual = self.labels();
        let mut expected = name.labels();
        loop {
            match (actual.next(), expected.next()) {
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {}
                (None, None) => return true,
                _ => return false,
            }
        }
    }
}
