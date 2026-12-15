//! Borrowed DNS wire views over a caller-owned packet.
//!
//! These validate the message envelope, section bounds and owner/question
//! names. RDATA is opaque wire data: type-specific validation is a separate
//! operation. Do not substitute structural parsing for full DNS validation.

use dns_lattice_core::{Error, Result};

use crate::{
    Class, Header, RecordType,
    edns::{OPT_RTYPE, opt_class},
    message::{decode_header, read_u16, read_u32},
};

pub use crate::wire_name::NameRef;

/// A question with its name borrowed from the original packet.
#[derive(Debug)]
pub struct QuestionRef<'a> {
    /// Encoded question name.
    pub name: NameRef<'a>,
    /// Requested record type.
    pub qtype: RecordType,
    /// Requested class.
    pub qclass: Class,
}

fn question<'a>(packet: &'a [u8], position: &mut usize) -> Result<QuestionRef<'a>> {
    Ok(QuestionRef {
        name: NameRef::parse(packet, position)?,
        qtype: RecordType::from_u16(read_u16(packet, position)?),
        qclass: Class::from_u16(read_u16(packet, position)?)?,
    })
}

/// A resource record with its name and raw RDATA borrowed from the packet.
/// Raw RDATA may contain DNS compression pointers into the full message.
#[derive(Debug)]
pub struct RecordRef<'a> {
    /// Encoded owner name.
    pub name: NameRef<'a>,
    /// Record type.
    pub rtype: RecordType,
    /// Class (UDP payload size for OPT).
    pub class: Class,
    /// TTL, clamped for ordinary records as in the owned decoder.
    pub ttl: u32,
    packet: &'a [u8],
    start: usize,
    end: usize,
}

impl<'a> RecordRef<'a> {
    /// Raw RDATA bytes, at their original address in the packet.
    pub fn rdata(&self) -> &'a [u8] {
        &self.packet[self.start..self.end]
    }

    /// Offset of the RDATA within the full packet.
    pub fn rdata_offset(&self) -> usize {
        self.start
    }

    /// Full original packet for type-specific compressed-name interpretation.
    pub fn packet(&self) -> &'a [u8] {
        self.packet
    }
}

fn record<'a>(packet: &'a [u8], position: &mut usize) -> Result<RecordRef<'a>> {
    let name = NameRef::parse(packet, position)?;
    let raw_type = read_u16(packet, position)?;
    let raw_class = read_u16(packet, position)?;
    let is_opt = raw_type == OPT_RTYPE;
    let class = if is_opt {
        opt_class(raw_class)
    } else {
        Class::from_u16(raw_class)?
    };
    let raw_ttl = read_u32(packet, position)?;
    let ttl = if !is_opt && raw_ttl & 0x8000_0000 != 0 {
        0
    } else {
        raw_ttl
    };
    let len = usize::from(read_u16(packet, position)?);
    let start = *position;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= packet.len())
        .ok_or(Error::Truncated { len: packet.len() })?;
    *position = end;
    Ok(RecordRef {
        name,
        rtype: RecordType::from_u16(raw_type),
        class,
        ttl,
        packet,
        start,
        end,
    })
}

/// A structurally checked message view. Holds only a borrow and section
/// offsets/counts, with no vectors of decoded questions or records.
/// Type-specific RDATA semantics are not validated by this view.
#[derive(Debug)]
pub struct MessageRef<'a> {
    packet: &'a [u8],
    header: Header,
    starts: [usize; 4],
    counts: [u16; 4],
}

impl<'a> MessageRef<'a> {
    /// Checks the envelope, section bounds, names and classes without
    /// allocating. Like the owned decoder, permits trailing packet bytes.
    pub fn parse(packet: &'a [u8]) -> Result<Self> {
        if packet.len() > usize::from(u16::MAX) {
            return Err(Error::MessageTooLong);
        }
        let mut position = 0;
        let (header, questions, answers, authorities, additionals) =
            decode_header(packet, &mut position)?;
        let counts = [questions, answers, authorities, additionals];
        let mut starts = [position; 4];
        for _ in 0..questions {
            question(packet, &mut position)?;
        }
        for section in 1..4 {
            starts[section] = position;
            for _ in 0..counts[section] {
                record(packet, &mut position)?;
            }
        }
        Ok(Self {
            packet,
            header,
            starts,
            counts,
        })
    }

    /// Original packet bytes, without copying.
    pub fn bytes(&self) -> &'a [u8] {
        self.packet
    }

    /// Decoded scalar header fields.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Lazily traverses borrowed questions.
    pub fn questions(&self) -> impl ExactSizeIterator<Item = QuestionRef<'a>> + use<'a> {
        let packet = self.packet;
        let mut position = self.starts[0];
        (0..self.counts[0])
            .map(move |_| question(packet, &mut position).expect("validated immutable question"))
    }

    fn records(&self, section: usize) -> impl ExactSizeIterator<Item = RecordRef<'a>> + use<'a> {
        let packet = self.packet;
        let mut position = self.starts[section];
        (0..self.counts[section])
            .map(move |_| record(packet, &mut position).expect("validated immutable record"))
    }

    /// Lazily traverses answer records.
    pub fn answers(&self) -> impl ExactSizeIterator<Item = RecordRef<'a>> + use<'a> {
        self.records(1)
    }

    /// Lazily traverses authority records.
    pub fn authorities(&self) -> impl ExactSizeIterator<Item = RecordRef<'a>> + use<'a> {
        self.records(2)
    }

    /// Lazily traverses additional records.
    pub fn additionals(&self) -> impl ExactSizeIterator<Item = RecordRef<'a>> + use<'a> {
        self.records(3)
    }
}

#[cfg(test)]
mod tests;
