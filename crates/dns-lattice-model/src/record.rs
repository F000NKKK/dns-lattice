//! DNS record types and resource-data (`RDATA`) encode/decode.

use std::net::{Ipv4Addr, Ipv6Addr};

use dns_lattice_core::{Error, Result};

use super::Name;
use super::message::{decode_name, encode_name, read_u16, read_u32, write_u16, write_u32};

/// A DNS resource record type (RFC 1035 §3.2.2 and later RFCs).
///
/// Only the types this crate's stage-0.1 consumers need are enumerated
/// individually; every other value round-trips through [`Other`](RecordType::Other).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordType {
    /// A host address (IPv4).
    A,
    /// A host address (IPv6).
    Aaaa,
    /// The canonical name for an alias.
    Cname,
    /// A domain name pointer (reverse lookup).
    Ptr,
    /// An authoritative name server.
    Ns,
    /// Text strings.
    Txt,
    /// Mail exchange.
    Mx,
    /// Start of a zone of authority.
    Soa,
    /// Service binding (RFC 9460), RR type 64.
    Svcb,
    /// HTTPS service binding (RFC 9460), RR type 65.
    Https,
    /// TLS server certificate association (RFC 6698), RR type 52.
    Tlsa,
    /// Certification authority authorization (RFC 8659), RR type 257.
    Caa,
    /// Any record type not enumerated above, carrying its raw wire value.
    Other(u16),
}

impl RecordType {
    pub(crate) fn from_u16(value: u16) -> Self {
        match value {
            1 => RecordType::A,
            2 => RecordType::Ns,
            5 => RecordType::Cname,
            6 => RecordType::Soa,
            12 => RecordType::Ptr,
            15 => RecordType::Mx,
            16 => RecordType::Txt,
            28 => RecordType::Aaaa,
            52 => RecordType::Tlsa,
            64 => RecordType::Svcb,
            65 => RecordType::Https,
            257 => RecordType::Caa,
            other => RecordType::Other(other),
        }
    }

    pub(crate) fn to_u16(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Soa => 6,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
            RecordType::Tlsa => 52,
            RecordType::Svcb => 64,
            RecordType::Https => 65,
            RecordType::Caa => 257,
            RecordType::Other(value) => value,
        }
    }
}

/// One SvcParam of an SVCB or HTTPS record (RFC 9460 §2.2): a numeric key and
/// its opaque value bytes.
///
/// The key is a raw number rather than a closed enum so parameters assigned
/// after this release, and parameters this crate does not interpret, survive a
/// decode/encode round trip unchanged. The value is never reinterpreted here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcParam {
    key: u16,
    value: Vec<u8>,
}

impl SvcParam {
    /// Creates a parameter from its numeric key and raw value bytes.
    pub fn new(key: u16, value: Vec<u8>) -> Self {
        Self { key, value }
    }

    /// The numeric SvcParamKey.
    pub fn key(&self) -> u16 {
        self.key
    }

    /// The raw SvcParamValue bytes, exactly as they appeared on the wire.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// The RDATA of an SVCB (type 64) or HTTPS (type 65) record (RFC 9460 §2.2).
///
/// Parameters are kept in wire order. Decoding rejects keys that are not
/// strictly increasing (which also rejects duplicates), as RFC 9460 requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcbRdata {
    priority: u16,
    target: Name,
    params: Vec<SvcParam>,
}

impl SvcbRdata {
    /// Creates SVCB RDATA. Parameters must already be in strictly increasing key
    /// order; this is validated when the record is encoded or decoded.
    pub fn new(priority: u16, target: Name, params: Vec<SvcParam>) -> Self {
        Self {
            priority,
            target,
            params,
        }
    }

    /// The SvcPriority; zero denotes AliasMode.
    pub fn priority(&self) -> u16 {
        self.priority
    }

    /// The TargetName, stored uncompressed on the wire.
    pub fn target(&self) -> &Name {
        &self.target
    }

    /// The SvcParams in wire order.
    pub fn params(&self) -> &[SvcParam] {
        &self.params
    }

    /// The parameter with the numeric key `key`, if this record carries one.
    ///
    /// The lookup compares the raw [`SvcParam::key`] value and never
    /// interprets the parameter's bytes, so unknown and future parameter keys
    /// are found exactly like the ones this crate knows about. Because decoded
    /// and encodable parameters keep strictly increasing keys, at most one
    /// parameter can match.
    pub fn param(&self, key: u16) -> Option<&SvcParam> {
        self.params.iter().find(|param| param.key == key)
    }
}

/// The RDATA of a CAA record (RFC 8659 §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaaRdata {
    flags: u8,
    tag: Vec<u8>,
    value: Vec<u8>,
}

impl CaaRdata {
    /// Creates CAA RDATA. The tag must be 1 to 15 ASCII alphanumeric bytes; this
    /// is validated when the record is encoded or decoded.
    pub fn new(flags: u8, tag: Vec<u8>, value: Vec<u8>) -> Self {
        Self { flags, tag, value }
    }

    /// The flags octet, including the issuer-critical bit.
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// The property tag bytes, as they appeared on the wire.
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    /// The property value bytes; may be empty.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// The RDATA of a TLSA record (RFC 6698 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaRdata {
    certificate_usage: u8,
    selector: u8,
    matching_type: u8,
    association_data: Vec<u8>,
}

impl TlsaRdata {
    /// Creates TLSA RDATA from its certificate usage, selector, and matching
    /// type octets and the association data.
    pub fn new(
        certificate_usage: u8,
        selector: u8,
        matching_type: u8,
        association_data: Vec<u8>,
    ) -> Self {
        Self {
            certificate_usage,
            selector,
            matching_type,
            association_data,
        }
    }

    /// The certificate usage octet.
    pub fn certificate_usage(&self) -> u8 {
        self.certificate_usage
    }

    /// The selector octet.
    pub fn selector(&self) -> u8 {
        self.selector
    }

    /// The matching type octet.
    pub fn matching_type(&self) -> u8 {
        self.matching_type
    }

    /// The certificate association data; its meaning depends on the matching type.
    pub fn association_data(&self) -> &[u8] {
        &self.association_data
    }
}

/// A DNS record class (RFC 1035 §3.2.4). `0` is reserved and rejected.
///
/// The one exception is the EDNS(0) OPT pseudo-record (`TYPE` 41), whose
/// `CLASS` field carries a UDP payload size instead of a class: there `0`
/// decodes as [`Other(0)`](Class::Other). Read the payload size through
/// [`Edns::udp_payload_size`](crate::edns::Edns::udp_payload_size).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// The Internet.
    In,
    /// Chaos.
    Ch,
    /// Any class value not enumerated above, carrying its raw wire value.
    Other(u16),
}

impl Class {
    pub(crate) fn from_u16(value: u16) -> Result<Self> {
        match value {
            0 => Err(Error::InvalidClass(0)),
            1 => Ok(Class::In),
            3 => Ok(Class::Ch),
            other => Ok(Class::Other(other)),
        }
    }

    pub(crate) fn to_u16(self) -> u16 {
        match self {
            Class::In => 1,
            Class::Ch => 3,
            Class::Other(value) => value,
        }
    }
}

/// The resource-data payload of a [`ResourceRecord`](super::message::ResourceRecord),
/// distinguished by [`RecordType`].
///
/// An [`RData::Unknown`] carries any record type this crate does not
/// interpret; decoding an unrecognized `RTYPE` never fails, since a
/// conformant parser must tolerate record types it does not act on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RData {
    /// [`RecordType::A`].
    A(Ipv4Addr),
    /// [`RecordType::Aaaa`].
    Aaaa(Ipv6Addr),
    /// [`RecordType::Cname`].
    Cname(Name),
    /// [`RecordType::Ptr`].
    Ptr(Name),
    /// [`RecordType::Ns`].
    Ns(Name),
    /// [`RecordType::Txt`]: one entry per character-string.
    Txt(Vec<Vec<u8>>),
    /// [`RecordType::Mx`].
    Mx {
        /// Preference given to this exchange; lower values are preferred.
        preference: u16,
        /// The mail exchange host.
        exchange: Name,
    },
    /// [`RecordType::Soa`].
    Soa {
        /// The primary name server for the zone.
        mname: Name,
        /// The mailbox of the zone's administrator.
        rname: Name,
        /// The zone's version number.
        serial: u32,
        /// Seconds before the zone should be refreshed.
        refresh: u32,
        /// Seconds before a failed refresh should be retried.
        retry: u32,
        /// Seconds after which the zone is no longer authoritative.
        expire: u32,
        /// The negative-caching TTL (RFC 2308).
        minimum: u32,
    },
    /// [`RecordType::Svcb`] (RFC 9460).
    Svcb(SvcbRdata),
    /// [`RecordType::Https`] (RFC 9460); same RDATA layout as [`RData::Svcb`].
    Https(SvcbRdata),
    /// [`RecordType::Caa`] (RFC 8659).
    Caa(CaaRdata),
    /// [`RecordType::Tlsa`] (RFC 6698).
    Tlsa(TlsaRdata),
    /// Any record type not enumerated above.
    Unknown {
        /// The raw wire `RTYPE` value.
        rtype: u16,
        /// The raw `RDATA` bytes, unparsed.
        data: Vec<u8>,
    },
}

impl RData {
    pub(crate) fn record_type(&self) -> RecordType {
        match self {
            RData::A(_) => RecordType::A,
            RData::Aaaa(_) => RecordType::Aaaa,
            RData::Cname(_) => RecordType::Cname,
            RData::Ptr(_) => RecordType::Ptr,
            RData::Ns(_) => RecordType::Ns,
            RData::Txt(_) => RecordType::Txt,
            RData::Mx { .. } => RecordType::Mx,
            RData::Soa { .. } => RecordType::Soa,
            RData::Svcb(_) => RecordType::Svcb,
            RData::Https(_) => RecordType::Https,
            RData::Caa(_) => RecordType::Caa,
            RData::Tlsa(_) => RecordType::Tlsa,
            RData::Unknown { rtype, .. } => RecordType::Other(*rtype),
        }
    }

    pub(crate) fn encode(&self, buf: &mut Vec<u8>) -> Result<()> {
        match self {
            RData::A(addr) => buf.extend_from_slice(&addr.octets()),
            RData::Aaaa(addr) => buf.extend_from_slice(&addr.octets()),
            RData::Cname(name) | RData::Ptr(name) | RData::Ns(name) => encode_name(name, buf)?,
            RData::Txt(strings) => {
                for s in strings {
                    if s.len() > 255 {
                        return Err(Error::LabelTooLong { offset: buf.len() });
                    }
                    buf.push(s.len() as u8);
                    buf.extend_from_slice(s);
                }
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                write_u16(buf, *preference);
                encode_name(exchange, buf)?;
            }
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                encode_name(mname, buf)?;
                encode_name(rname, buf)?;
                write_u32(buf, *serial);
                write_u32(buf, *refresh);
                write_u32(buf, *retry);
                write_u32(buf, *expire);
                write_u32(buf, *minimum);
            }
            RData::Svcb(svcb) => encode_svcb(svcb, RecordType::Svcb.to_u16(), buf)?,
            RData::Https(svcb) => encode_svcb(svcb, RecordType::Https.to_u16(), buf)?,
            RData::Caa(caa) => encode_caa(caa, buf)?,
            RData::Tlsa(tlsa) => {
                buf.push(tlsa.certificate_usage);
                buf.push(tlsa.selector);
                buf.push(tlsa.matching_type);
                buf.extend_from_slice(&tlsa.association_data);
            }
            RData::Unknown { data, .. } => buf.extend_from_slice(data),
        }
        Ok(())
    }

    pub(crate) fn decode(
        buf: &[u8],
        pos: &mut usize,
        rtype: RecordType,
        rdlength: usize,
    ) -> Result<Self> {
        let start = *pos;
        let end = start
            .checked_add(rdlength)
            .filter(|&end| end <= buf.len())
            .ok_or(Error::Truncated { len: buf.len() })?;

        let rdata = match rtype {
            RecordType::A => {
                if rdlength != 4 {
                    return Err(Error::RDataLengthMismatch {
                        declared: rdlength as u16,
                    });
                }
                let addr =
                    Ipv4Addr::new(buf[start], buf[start + 1], buf[start + 2], buf[start + 3]);
                *pos += 4;
                RData::A(addr)
            }
            RecordType::Aaaa => {
                if rdlength != 16 {
                    return Err(Error::RDataLengthMismatch {
                        declared: rdlength as u16,
                    });
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[start..start + 16]);
                *pos += 16;
                RData::Aaaa(Ipv6Addr::from(octets))
            }
            RecordType::Cname => RData::Cname(decode_checked_name(buf, pos, start, rdlength)?),
            RecordType::Ptr => RData::Ptr(decode_checked_name(buf, pos, start, rdlength)?),
            RecordType::Ns => RData::Ns(decode_checked_name(buf, pos, start, rdlength)?),
            RecordType::Txt => {
                let mut strings = Vec::new();
                let mut p = start;
                while p < end {
                    let len = buf[p] as usize;
                    p += 1;
                    if p + len > end {
                        return Err(Error::RDataLengthMismatch {
                            declared: rdlength as u16,
                        });
                    }
                    strings.push(buf[p..p + len].to_vec());
                    p += len;
                }
                *pos = end;
                RData::Txt(strings)
            }
            RecordType::Mx => {
                let preference = read_u16(buf, pos)?;
                let exchange = decode_name(buf, pos)?;
                if *pos - start != rdlength {
                    return Err(Error::RDataLengthMismatch {
                        declared: rdlength as u16,
                    });
                }
                RData::Mx {
                    preference,
                    exchange,
                }
            }
            RecordType::Soa => {
                let mname = decode_name(buf, pos)?;
                let rname = decode_name(buf, pos)?;
                let serial = read_u32(buf, pos)?;
                let refresh = read_u32(buf, pos)?;
                let retry = read_u32(buf, pos)?;
                let expire = read_u32(buf, pos)?;
                let minimum = read_u32(buf, pos)?;
                if *pos - start != rdlength {
                    return Err(Error::RDataLengthMismatch {
                        declared: rdlength as u16,
                    });
                }
                RData::Soa {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                }
            }
            RecordType::Svcb => {
                let svcb = decode_svcb(buf, pos, start, rdlength, RecordType::Svcb.to_u16())?;
                RData::Svcb(svcb)
            }
            RecordType::Https => {
                let svcb = decode_svcb(buf, pos, start, rdlength, RecordType::Https.to_u16())?;
                RData::Https(svcb)
            }
            RecordType::Caa => RData::Caa(decode_caa(buf, pos, start, rdlength)?),
            RecordType::Tlsa => {
                // RFC 6698 §2.1: usage, selector, and matching-type octets, then
                // the certificate association data.
                // Values that are not assigned are kept as received.
                if rdlength < 3 {
                    return Err(Error::RDataLengthMismatch {
                        declared: rdlength as u16,
                    });
                }
                let certificate_usage = buf[start];
                let selector = buf[start + 1];
                let matching_type = buf[start + 2];
                let association_data = buf[start + 3..end].to_vec();
                *pos = end;
                RData::Tlsa(TlsaRdata {
                    certificate_usage,
                    selector,
                    matching_type,
                    association_data,
                })
            }
            RecordType::Other(value) => {
                let data = buf[start..end].to_vec();
                *pos = end;
                RData::Unknown { rtype: value, data }
            }
        };
        Ok(rdata)
    }
}

fn decode_checked_name(buf: &[u8], pos: &mut usize, start: usize, rdlength: usize) -> Result<Name> {
    let name = decode_name(buf, pos)?;
    if *pos - start != rdlength {
        return Err(Error::RDataLengthMismatch {
            declared: rdlength as u16,
        });
    }
    Ok(name)
}

/// Encodes SVCB/HTTPS RDATA: priority, uncompressed TargetName, then each
/// SvcParam as `key(2) len(2) value`. Keys must be strictly increasing.
/// `rtype` is the record's actual wire RTYPE (64 or 65) reported by
/// [`Error::InvalidRData`].
fn encode_svcb(svcb: &SvcbRdata, rtype: u16, buf: &mut Vec<u8>) -> Result<()> {
    check_svcb_params(&svcb.params).map_err(|()| Error::InvalidRData { rtype })?;
    write_u16(buf, svcb.priority);
    encode_name(&svcb.target, buf)?;
    for param in &svcb.params {
        let len = u16::try_from(param.value.len()).map_err(|_| Error::MessageTooLong)?;
        write_u16(buf, param.key);
        write_u16(buf, len);
        buf.extend_from_slice(&param.value);
    }
    Ok(())
}

/// Decodes SVCB/HTTPS RDATA, bounded by `rdlength`. `rtype` is the record's
/// actual wire RTYPE (64 or 65) reported by [`Error::InvalidRData`].
fn decode_svcb(
    buf: &[u8],
    pos: &mut usize,
    start: usize,
    rdlength: usize,
    rtype: u16,
) -> Result<SvcbRdata> {
    let end = start + rdlength;
    let priority = read_rdata_u16(buf, pos, end, rdlength)?;
    let target = decode_svcb_target(buf, pos, end, rdlength, rtype)?;
    let mut params = Vec::new();
    let mut previous_key: Option<u16> = None;
    while *pos < end {
        // RFC 9460 §2.2: each SvcParam is key(2), length(2), value. Every field
        // read is bounded by the record's RDLENGTH, so a header that lies about
        // a length never reaches outside the RDATA.
        let key = read_rdata_u16(buf, pos, end, rdlength)?;
        let len = read_rdata_u16(buf, pos, end, rdlength)? as usize;
        if len > end - *pos {
            return Err(Error::RDataLengthMismatch {
                declared: rdlength as u16,
            });
        }
        if previous_key.is_some_and(|previous| key <= previous) {
            return Err(Error::InvalidRData { rtype });
        }
        previous_key = Some(key);
        let value = buf[*pos..*pos + len].to_vec();
        *pos += len;
        params.push(SvcParam { key, value });
    }
    if *pos != end {
        return Err(Error::RDataLengthMismatch {
            declared: rdlength as u16,
        });
    }
    Ok(SvcbRdata {
        priority,
        target,
        params,
    })
}

/// Decodes an uncompressed SVCB/HTTPS TargetName within RDATA `[.., end)`.
///
/// RFC 9460 §2.2 forbids compression here, including a compression pointer
/// after one or more labels (`\x04blog\xC0\x0C`). [`decode_name`] would follow
/// such a pointer, so the name is rejected whenever a label-length octet has
/// a nonzero two-bit prefix (compressed or reserved label forms). The target
/// name must terminate within RDATA; SvcParam fields may follow it.
fn decode_svcb_target(
    buf: &[u8],
    pos: &mut usize,
    end: usize,
    rdlength: usize,
    rtype: u16,
) -> Result<Name> {
    let mut cur = *pos;
    loop {
        if cur >= end {
            return Err(Error::RDataLengthMismatch {
                declared: rdlength as u16,
            });
        }
        let len_byte = buf[cur];
        if len_byte & 0xC0 != 0 {
            return Err(Error::InvalidRData { rtype });
        }
        cur += 1;
        if len_byte == 0 {
            break;
        }
        let len = len_byte as usize;
        if cur + len > end {
            return Err(Error::RDataLengthMismatch {
                declared: rdlength as u16,
            });
        }
        cur += len;
    }
    let target = decode_name(buf, pos)?;
    debug_assert_eq!(*pos, cur);
    Ok(target)
}

/// Reads a big-endian u16 field that must lie entirely inside RDATA `[.., end)`.
fn read_rdata_u16(buf: &[u8], pos: &mut usize, end: usize, rdlength: usize) -> Result<u16> {
    if end - *pos < 2 {
        return Err(Error::RDataLengthMismatch {
            declared: rdlength as u16,
        });
    }
    read_u16(buf, pos)
}

/// Validates that SvcParam keys are strictly increasing (RFC 9460 §2.2).
fn check_svcb_params(params: &[SvcParam]) -> std::result::Result<(), ()> {
    let mut previous: Option<u16> = None;
    for param in params {
        if previous.is_some_and(|previous| param.key <= previous) {
            return Err(());
        }
        previous = Some(param.key);
    }
    Ok(())
}

/// Returns whether `tag` is a valid CAA property tag: 1 to 15 ASCII
/// alphanumeric bytes (RFC 8659 §4.1).
fn is_valid_caa_tag(tag: &[u8]) -> bool {
    (1..=15).contains(&tag.len()) && tag.iter().all(u8::is_ascii_alphanumeric)
}

/// Encodes CAA RDATA: flags, tag length, tag, then the value bytes.
fn encode_caa(caa: &CaaRdata, buf: &mut Vec<u8>) -> Result<()> {
    if !is_valid_caa_tag(&caa.tag) {
        return Err(Error::InvalidRData {
            rtype: RecordType::Caa.to_u16(),
        });
    }
    buf.push(caa.flags);
    buf.push(caa.tag.len() as u8);
    buf.extend_from_slice(&caa.tag);
    buf.extend_from_slice(&caa.value);
    Ok(())
}

/// Decodes CAA RDATA, bounded by `rdlength`.
fn decode_caa(buf: &[u8], pos: &mut usize, start: usize, rdlength: usize) -> Result<CaaRdata> {
    let end = start + rdlength;
    if rdlength < 2 {
        return Err(Error::RDataLengthMismatch {
            declared: rdlength as u16,
        });
    }
    let flags = buf[start];
    let tag_len = buf[start + 1] as usize;
    if 2 + tag_len > rdlength {
        return Err(Error::RDataLengthMismatch {
            declared: rdlength as u16,
        });
    }
    let tag = buf[start + 2..start + 2 + tag_len].to_vec();
    if !is_valid_caa_tag(&tag) {
        return Err(Error::InvalidRData {
            rtype: RecordType::Caa.to_u16(),
        });
    }
    let value = buf[start + 2 + tag_len..end].to_vec();
    *pos = end;
    Ok(CaaRdata { flags, tag, value })
}

#[cfg(test)]
mod typed_rdata_tests {
    use super::*;
    use crate::message::{Header, Message, Opcode, Question, Rcode, ResourceRecord};

    fn single(rtype: RecordType, rdata: RData) -> Message {
        Message {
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
        }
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
}
