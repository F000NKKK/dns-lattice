//! The DNS message envelope: header, question, resource records, and the
//! full message with wire encode/decode.

use dns_lattice_core::{Error, Result};

use super::edns::{Edns, OPT_RTYPE, opt_class, opt_data};
use super::record::{Class, RData, RecordType};

/// An owned, case-preserving DNS domain name.
///
/// Equality and hashing compare ASCII-lowercased labels, while encoding
/// preserves the original case. Non-root names own one contiguous allocation:
/// a label count followed by uncompressed length-prefixed labels (the root
/// terminator is implicit). The root owns no allocation.
#[derive(Clone)]
pub struct Name(Box<[u8]>);

impl Name {
    /// The root name (zero labels).
    pub fn root() -> Self {
        Self(Box::default())
    }

    /// Parses a name from its ASCII presentation form (e.g.
    /// `"example.com"` or `"example.com."`).
    ///
    /// A trailing dot is accepted and stripped. Empty labels (consecutive
    /// or leading dots), labels over 63 bytes, non-ASCII bytes, or a total
    /// encoded length over 255 bytes are rejected.
    pub fn from_ascii(s: &str) -> Result<Self> {
        if s.is_empty() || s == "." {
            return Ok(Self::root());
        }
        let trimmed = s.strip_suffix('.').unwrap_or(s);
        let mut builder = NameBuilder::new();
        for part in trimmed.split('.') {
            if part.is_empty() || !part.is_ascii() {
                return Err(Error::InvalidName);
            }
            if part.len() > 63 {
                return Err(Error::LabelTooLong { offset: 0 });
            }
            builder.push(part.as_bytes())?;
        }
        Ok(builder.finish())
    }

    /// Builds a name directly from wire labels, preserving case and arbitrary
    /// label bytes. Unlike presentation parsing, embedded dots and non-ASCII
    /// octets are legal. Empty labels and oversized names are rejected.
    pub(crate) fn from_labels<'a>(labels: impl IntoIterator<Item = &'a [u8]>) -> Result<Self> {
        let mut builder = NameBuilder::new();
        for label in labels {
            if label.is_empty() {
                return Err(Error::InvalidName);
            }
            if label.len() > 63 {
                return Err(Error::LabelTooLong { offset: 0 });
            }
            builder.push(label)?;
        }
        Ok(builder.finish())
    }

    /// Drops leftmost labels without reconstructing the name through text.
    pub(crate) fn suffix(&self, skip: usize) -> Self {
        let count = self.label_count().saturating_sub(skip);
        if count == 0 {
            return Self::root();
        }
        let mut wire = self.wire_labels();
        for _ in 0..skip {
            wire = &wire[usize::from(wire[0]) + 1..];
        }
        let mut packed = Vec::with_capacity(wire.len() + 1);
        packed.push(count as u8);
        packed.extend_from_slice(wire);
        Self(packed.into_boxed_slice())
    }

    /// Iterates over this name's labels, most specific first.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut remaining = self.wire_labels();
        std::iter::from_fn(move || {
            let (&len, rest) = remaining.split_first()?;
            let (label, tail) = rest.split_at(usize::from(len));
            remaining = tail;
            Some(label)
        })
    }

    /// Whether this is the root name (zero labels).
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Length of the uncompressed wire representation, including the root
    /// terminator (one byte for the root name).
    pub fn wire_len(&self) -> usize {
        self.wire_labels().len() + 1
    }

    fn wire_labels(&self) -> &[u8] {
        self.0.get(1..).unwrap_or_default()
    }

    /// Canonical matcher key: length-prefixed lowercase labels with a root
    /// terminator, except that the root itself uses an empty key.
    pub(crate) fn canonical_key<'a>(&self, buffer: &'a mut [u8; 255]) -> &'a [u8] {
        let wire = self.wire_labels();
        if wire.is_empty() {
            return &[];
        }
        let len = wire.len();
        buffer[..len].copy_from_slice(wire);
        buffer[..len].make_ascii_lowercase();
        buffer[len] = 0;
        &buffer[..=len]
    }

    /// Transfers the existing packed allocation to the matcher. Replaces
    /// the count prefix with the root terminator without allocating again.
    pub(crate) fn into_canonical_key(mut self) -> Box<[u8]> {
        if !self.0.is_empty() {
            self.0.rotate_left(1);
            let last = self.0.len() - 1;
            self.0[last] = 0;
            self.0.make_ascii_lowercase();
        }
        self.0
    }

    /// The number of labels in this name (0 for the root name).
    pub(crate) fn label_count(&self) -> usize {
        usize::from(self.0.first().copied().unwrap_or(0))
    }

    /// Whether this name's rightmost labels equal `suffix` (case-insensitive).
    /// A name is always its own suffix.
    pub(crate) fn ends_with(&self, suffix: &Name) -> bool {
        let Some(skip) = self.label_count().checked_sub(suffix.label_count()) else {
            return false;
        };
        let mut tail = self.wire_labels();
        for _ in 0..skip {
            tail = &tail[usize::from(tail[0]) + 1..];
        }
        tail.eq_ignore_ascii_case(suffix.wire_labels())
    }
}

/// A bounded construction buffer. Validation happens before ownership is
/// established, so no partially parsed name can allocate on the heap.
struct NameBuilder {
    bytes: [u8; 255],
    len: usize,
}

impl NameBuilder {
    fn new() -> Self {
        Self {
            bytes: [0; 255],
            len: 1,
        }
    }

    fn push(&mut self, label: &[u8]) -> Result<()> {
        debug_assert!(!label.is_empty() && label.len() <= 63);
        let end = self.len + 1 + label.len();
        if end > self.bytes.len() {
            return Err(Error::NameTooLong);
        }
        self.bytes[0] += 1;
        self.bytes[self.len] = label.len() as u8;
        self.bytes[self.len + 1..end].copy_from_slice(label);
        self.len = end;
        Ok(())
    }

    fn finish(self) -> Name {
        if self.len == 1 {
            Name::root()
        } else {
            Name(self.bytes[..self.len].into())
        }
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        // Length prefixes are <=63, outside the ASCII uppercase range.
        // Folding the whole wire-label sequence cannot change boundaries.
        self.wire_labels().eq_ignore_ascii_case(other.wire_labels())
    }
}

impl Eq for Name {}

impl std::hash::Hash for Name {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let wire = self.wire_labels();
        let mut canonical = [0_u8; 254];
        let canonical = &mut canonical[..wire.len()];
        canonical.copy_from_slice(wire);
        canonical.make_ascii_lowercase();
        state.write_usize(wire.len());
        state.write(canonical);
    }
}

impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.labels()).finish()
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_root() {
            return write!(f, ".");
        }
        for label in self.labels() {
            write!(f, "{}.", String::from_utf8_lossy(label))?;
        }
        Ok(())
    }
}

/// A DNS message opcode (RFC 1035 §4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// A standard query.
    Query,
    /// An inverse query (obsolete, RFC 3425).
    IQuery,
    /// A server status request.
    Status,
    /// A zone change notification (RFC 1996).
    Notify,
    /// A dynamic update (RFC 2136).
    Update,
    /// Any opcode value not enumerated above (0-15).
    Other(u8),
}

impl Opcode {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Opcode::Query,
            1 => Opcode::IQuery,
            2 => Opcode::Status,
            4 => Opcode::Notify,
            5 => Opcode::Update,
            other => Opcode::Other(other),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Opcode::Query => 0,
            Opcode::IQuery => 1,
            Opcode::Status => 2,
            Opcode::Notify => 4,
            Opcode::Update => 5,
            Opcode::Other(value) => value & 0x0F,
        }
    }
}

/// A DNS message response code (RFC 1035 §4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rcode {
    /// No error.
    NoError,
    /// Format error.
    FormErr,
    /// Server failure.
    ServFail,
    /// Non-existent domain.
    NxDomain,
    /// Not implemented.
    NotImp,
    /// Query refused.
    Refused,
    /// Any response code value not enumerated above (0-15).
    Other(u8),
}

impl Rcode {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Rcode::NoError,
            1 => Rcode::FormErr,
            2 => Rcode::ServFail,
            3 => Rcode::NxDomain,
            4 => Rcode::NotImp,
            5 => Rcode::Refused,
            other => Rcode::Other(other),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Rcode::NoError => 0,
            Rcode::FormErr => 1,
            Rcode::ServFail => 2,
            Rcode::NxDomain => 3,
            Rcode::NotImp => 4,
            Rcode::Refused => 5,
            Rcode::Other(value) => value & 0x0F,
        }
    }
}

/// A DNS message header (RFC 1035 §4.1.1).
///
/// Section counts are not stored here: [`Message::encode`] derives them
/// from its question/answer/authority/additional vector lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The query identifier, echoed between a query and its response.
    pub id: u16,
    /// Whether this message is a response (`true`) or a query (`false`).
    pub qr: bool,
    /// The kind of query this message performs.
    pub opcode: Opcode,
    /// Whether the responding server is authoritative for the queried
    /// name.
    pub authoritative: bool,
    /// Whether this message was truncated for the transport it was sent
    /// over.
    pub truncated: bool,
    /// Whether the client requests recursive resolution.
    pub recursion_desired: bool,
    /// Whether the server supports recursive resolution.
    pub recursion_available: bool,
    /// The sender asserts that the relevant answer data was authenticated.
    /// This flag alone does not establish trust in the sender or the data.
    pub authenticated_data: bool,
    /// The client requests that the upstream not enforce DNSSEC validation.
    pub checking_disabled: bool,
    /// The response status.
    pub rcode: Rcode,
}

/// A DNS question (RFC 1035 §4.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The queried name.
    pub name: Name,
    /// The queried record type.
    pub qtype: RecordType,
    /// The queried record class.
    pub qclass: Class,
}

/// A DNS resource record (RFC 1035 §4.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    /// The record's owner name.
    pub name: Name,
    /// The record's type; also determines `rdata`'s variant.
    pub rtype: RecordType,
    /// The record's class.
    pub class: Class,
    /// Seconds this record may be cached, clamped to zero if the wire
    /// value read as negative under RFC 2181's signed framing.
    ///
    /// An OPT pseudo-record (`TYPE` 41) is the exception: its `TTL` field
    /// holds the extended `RCODE`, EDNS version and flags rather than a
    /// lifetime, so it is decoded as received without the clamp. See
    /// [`Message::edns`].
    pub ttl: u32,
    /// The record's type-specific data.
    pub rdata: RData,
}

/// A complete DNS message (RFC 1035 §4.1): header plus the four sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The message header.
    pub header: Header,
    /// The question section.
    pub questions: Vec<Question>,
    /// The answer section.
    pub answers: Vec<ResourceRecord>,
    /// The authority section.
    pub authorities: Vec<ResourceRecord>,
    /// The additional section.
    pub additionals: Vec<ResourceRecord>,
}

impl Message {
    /// Decodes a message from its wire representation.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut pos = 0;
        let (header, qc, ac, nsc, arc) = decode_header(bytes, &mut pos)?;

        // A root question occupies at least five bytes; a resource
        // record at least eleven. Untrusted header counts must never
        // trigger a reservation disproportionate to the received data.
        let mut questions = Vec::with_capacity(usize::from(qc).min((bytes.len() - pos) / 5));
        for _ in 0..qc {
            questions.push(decode_question(bytes, &mut pos)?);
        }
        let mut answers = Vec::with_capacity(usize::from(ac).min((bytes.len() - pos) / 11));
        for _ in 0..ac {
            answers.push(decode_rr(bytes, &mut pos)?);
        }
        let mut authorities = Vec::with_capacity(usize::from(nsc).min((bytes.len() - pos) / 11));
        for _ in 0..nsc {
            authorities.push(decode_rr(bytes, &mut pos)?);
        }
        let mut additionals = Vec::with_capacity(usize::from(arc).min((bytes.len() - pos) / 11));
        for _ in 0..arc {
            additionals.push(decode_rr(bytes, &mut pos)?);
        }

        Ok(Message {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Encodes this message to a freshly allocated buffer.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Encodes this message into an existing buffer, appending to it.
    ///
    /// The length limit applies to this message, not the existing prefix.
    /// On error the original contents and length are preserved.
    pub fn encode_into(&self, buf: &mut Vec<u8>) -> Result<()> {
        let start = buf.len();
        let result = self.append_message(buf, start);
        if result.is_err() {
            buf.truncate(start);
        }
        result
    }

    fn append_message(&self, buf: &mut Vec<u8>, start: usize) -> Result<()> {
        let qc = to_u16_count(self.questions.len())?;
        let ac = to_u16_count(self.answers.len())?;
        let nsc = to_u16_count(self.authorities.len())?;
        let arc = to_u16_count(self.additionals.len())?;

        encode_header(&self.header, (qc, ac, nsc, arc), buf);
        for question in &self.questions {
            encode_question(question, buf)?;
            if buf.len() - start > u16::MAX as usize {
                return Err(Error::MessageTooLong);
            }
        }
        for rr in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            encode_rr(rr, buf)?;
            if buf.len() - start > u16::MAX as usize {
                return Err(Error::MessageTooLong);
            }
        }
        Ok(())
    }

    /// Parses the EDNS(0) OPT pseudo-record (RFC 6891) in the additional
    /// section.
    ///
    /// An OPT record is a record in [`additionals`](Self::additionals)
    /// whose `rdata` is [`RData::Unknown`] with `rtype` 41. Records in the
    /// answer and authority sections are not inspected. A `version` other
    /// than 0 is returned as-is, not rejected.
    ///
    /// Returns `Ok(None)` when there is no OPT record.
    ///
    /// # Errors
    ///
    /// - [`Error::CountMismatch`] if there is more than one OPT record;
    /// - [`Error::InvalidName`] if the OPT owner name is not the root;
    /// - [`Error::RDataLengthMismatch`] if an option header or option data
    ///   runs past the end of the record's data, or 1–3 bytes are left over
    ///   after the last option.
    pub fn edns(&self) -> Result<Option<Edns>> {
        let mut found = None;
        for record in &self.additionals {
            if let Some(data) = opt_data(&record.rdata) {
                if found.is_some() {
                    return Err(Error::CountMismatch);
                }
                found = Some((record, data));
            }
        }
        found
            .map(|(record, data)| Edns::from_record(record, data))
            .transpose()
    }

    /// Replaces the EDNS(0) OPT pseudo-record in the additional section.
    ///
    /// Every existing OPT record is removed from
    /// [`additionals`](Self::additionals); with `Some(edns)`, exactly one
    /// OPT record built from `edns` is then appended at the end. Other
    /// additional records keep their relative order.
    ///
    /// ```
    /// use dns_lattice_model::{Edns, Header, Message, Opcode, Rcode};
    ///
    /// let mut message = Message {
    ///     header: Header {
    ///         id: 1,
    ///         qr: false,
    ///         opcode: Opcode::Query,
    ///         authoritative: false,
    ///         truncated: false,
    ///         recursion_desired: true,
    ///         recursion_available: false,
    ///         authenticated_data: false,
    ///         checking_disabled: false,
    ///         rcode: Rcode::NoError,
    ///     },
    ///     questions: vec![],
    ///     answers: vec![],
    ///     authorities: vec![],
    ///     additionals: vec![],
    /// };
    /// message.set_edns(Some(Edns::new(1232)));
    /// let decoded = Message::decode(&message.encode().unwrap()).unwrap();
    /// assert_eq!(decoded.edns().unwrap(), Some(Edns::new(1232)));
    ///
    /// message.set_edns(None);
    /// assert!(message.additionals.is_empty());
    /// ```
    pub fn set_edns(&mut self, edns: Option<Edns>) {
        self.additionals
            .retain(|record| opt_data(&record.rdata).is_none());
        if let Some(edns) = edns {
            self.additionals.push(edns.to_record());
        }
    }
}

fn to_u16_count(len: usize) -> Result<u16> {
    u16::try_from(len).map_err(|_| Error::MessageTooLong)
}

fn decode_header(buf: &[u8], pos: &mut usize) -> Result<(Header, u16, u16, u16, u16)> {
    let id = read_u16(buf, pos)?;
    let flags = read_u16(buf, pos)?;
    let qdcount = read_u16(buf, pos)?;
    let ancount = read_u16(buf, pos)?;
    let nscount = read_u16(buf, pos)?;
    let arcount = read_u16(buf, pos)?;

    let header = Header {
        id,
        qr: flags & 0x8000 != 0,
        opcode: Opcode::from_u8(((flags >> 11) & 0x0F) as u8),
        authoritative: flags & 0x0400 != 0,
        truncated: flags & 0x0200 != 0,
        recursion_desired: flags & 0x0100 != 0,
        recursion_available: flags & 0x0080 != 0,
        authenticated_data: flags & 0x0020 != 0,
        checking_disabled: flags & 0x0010 != 0,
        rcode: Rcode::from_u8((flags & 0x0F) as u8),
    };
    Ok((header, qdcount, ancount, nscount, arcount))
}

fn encode_header(header: &Header, counts: (u16, u16, u16, u16), buf: &mut Vec<u8>) {
    let mut flags: u16 = 0;
    if header.qr {
        flags |= 0x8000;
    }
    flags |= (header.opcode.to_u8() as u16) << 11;
    if header.authoritative {
        flags |= 0x0400;
    }
    if header.truncated {
        flags |= 0x0200;
    }
    if header.recursion_desired {
        flags |= 0x0100;
    }
    if header.recursion_available {
        flags |= 0x0080;
    }
    if header.authenticated_data {
        flags |= 0x0020;
    }
    if header.checking_disabled {
        flags |= 0x0010;
    }
    flags |= header.rcode.to_u8() as u16;

    write_u16(buf, header.id);
    write_u16(buf, flags);
    write_u16(buf, counts.0);
    write_u16(buf, counts.1);
    write_u16(buf, counts.2);
    write_u16(buf, counts.3);
}

fn decode_question(buf: &[u8], pos: &mut usize) -> Result<Question> {
    let name = decode_name(buf, pos)?;
    let qtype = RecordType::from_u16(read_u16(buf, pos)?);
    let qclass = Class::from_u16(read_u16(buf, pos)?)?;
    Ok(Question {
        name,
        qtype,
        qclass,
    })
}

fn encode_question(question: &Question, buf: &mut Vec<u8>) -> Result<()> {
    encode_name(&question.name, buf)?;
    write_u16(buf, question.qtype.to_u16());
    write_u16(buf, question.qclass.to_u16());
    Ok(())
}

fn decode_rr(buf: &[u8], pos: &mut usize) -> Result<ResourceRecord> {
    let name = decode_name(buf, pos)?;
    let rtype_raw = read_u16(buf, pos)?;
    let rtype = RecordType::from_u16(rtype_raw);
    let is_opt = rtype_raw == OPT_RTYPE;
    let class_raw = read_u16(buf, pos)?;
    // An OPT record's CLASS is a UDP payload size (RFC 6891 §6.1.2), so 0
    // is a legal value there and nowhere else.
    let class = if is_opt {
        opt_class(class_raw)
    } else {
        Class::from_u16(class_raw)?
    };
    let ttl_raw = read_u32(buf, pos)?;
    // RFC 2181 frames TTL as a signed 32-bit value; a wire value with the
    // sign bit set is non-conformant and clamped to zero rather than kept
    // negative. An OPT record's TTL carries the extended RCODE, version and
    // flags (RFC 6891 §6.1.3) and is kept as received.
    let ttl = if !is_opt && ttl_raw & 0x8000_0000 != 0 {
        0
    } else {
        ttl_raw
    };
    let rdlength = read_u16(buf, pos)? as usize;
    let rdata = RData::decode(buf, pos, rtype, rdlength)?;
    Ok(ResourceRecord {
        name,
        rtype,
        class,
        ttl,
        rdata,
    })
}

fn encode_rr(rr: &ResourceRecord, buf: &mut Vec<u8>) -> Result<()> {
    // The declared RTYPE must agree with the RDATA variant, otherwise the
    // packet would contradict the record it was built from.
    if rr.rtype != rr.rdata.record_type() {
        return Err(Error::InvalidRData {
            rtype: rr.rtype.to_u16(),
        });
    }
    encode_name(&rr.name, buf)?;
    write_u16(buf, rr.rdata.record_type().to_u16());
    write_u16(buf, rr.class.to_u16());
    write_u32(buf, rr.ttl);

    let placeholder = buf.len();
    buf.extend_from_slice(&[0, 0]);
    let start = buf.len();
    rr.rdata.encode(buf)?;
    let len = buf.len() - start;
    let len_u16 = u16::try_from(len).map_err(|_| Error::MessageTooLong)?;
    buf[placeholder..placeholder + 2].copy_from_slice(&len_u16.to_be_bytes());
    Ok(())
}

/// Decodes a DNS name at `*pos`, following compression pointers
/// (RFC 1035 §4.1.4). A pointer must reference a strictly earlier offset
/// than its own. The expanded 255-byte name limit also bounds cycles
/// involving ordinary labels between compression pointers.
pub(crate) fn decode_name(buf: &[u8], pos: &mut usize) -> Result<Name> {
    let mut builder = NameBuilder::new();
    let mut cur = *pos;
    let mut jumped = false;
    let mut real_end = 0usize;

    loop {
        if cur >= buf.len() {
            return Err(Error::Truncated { len: buf.len() });
        }
        let len_byte = buf[cur];
        if len_byte & 0xC0 == 0xC0 {
            if cur + 1 >= buf.len() {
                return Err(Error::Truncated { len: buf.len() });
            }
            let pointer = (((len_byte as usize) & 0x3F) << 8) | buf[cur + 1] as usize;
            if !jumped {
                real_end = cur + 2;
                jumped = true;
            }
            if pointer >= cur {
                return Err(Error::BadNamePointer { offset: cur });
            }
            cur = pointer;
            continue;
        }
        if len_byte & 0xC0 != 0 {
            return Err(Error::BadNamePointer { offset: cur });
        }
        if len_byte == 0 {
            cur += 1;
            break;
        }
        let len = len_byte as usize;
        if len > 63 {
            return Err(Error::LabelTooLong { offset: cur });
        }
        cur += 1;
        if cur + len > buf.len() {
            return Err(Error::Truncated { len: buf.len() });
        }
        builder.push(&buf[cur..cur + len])?;
        cur += len;
    }

    *pos = if jumped { real_end } else { cur };
    Ok(builder.finish())
}

/// Encodes a DNS name without compression (RFC 1035 §4.1.4 compression is
/// a size optimization for messages this crate builds itself and is not
/// implemented here).
pub(crate) fn encode_name(name: &Name, buf: &mut Vec<u8>) -> Result<()> {
    let wire = name.wire_labels();
    if wire.len() > 254 {
        return Err(Error::NameTooLong);
    }
    buf.extend_from_slice(wire);
    buf.push(0);
    Ok(())
}

pub(crate) fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > buf.len() {
        return Err(Error::Truncated { len: buf.len() });
    }
    let value = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(value)
}

pub(crate) fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > buf.len() {
        return Err(Error::Truncated { len: buf.len() });
    }
    let value = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(value)
}

pub(crate) fn write_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn write_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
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
            encode_header(&header, (0, 0, 0, 0), &mut wire);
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
}
