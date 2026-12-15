//! DNS record types and resource-data (`RDATA`) encode/decode.

use std::net::{Ipv4Addr, Ipv6Addr};

use dns_lattice_core::{Error, Result};

use super::Name;
use super::message::{decode_name, encode_name, read_u16, read_u32};
use crate::wire_writer::WireWrite;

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

    pub(crate) fn encode(&self, buf: &mut impl WireWrite) -> Result<()> {
        match self {
            RData::A(addr) => buf.put(&addr.octets())?,
            RData::Aaaa(addr) => buf.put(&addr.octets())?,
            RData::Cname(name) | RData::Ptr(name) | RData::Ns(name) => encode_name(name, buf)?,
            RData::Txt(strings) => {
                for s in strings {
                    if s.len() > 255 {
                        return Err(Error::LabelTooLong {
                            offset: buf.position(),
                        });
                    }
                    buf.put_byte(s.len() as u8)?;
                    buf.put(s)?;
                }
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                buf.put_u16(*preference)?;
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
                buf.put_u32(*serial)?;
                buf.put_u32(*refresh)?;
                buf.put_u32(*retry)?;
                buf.put_u32(*expire)?;
                buf.put_u32(*minimum)?;
            }
            RData::Svcb(svcb) => encode_svcb(svcb, RecordType::Svcb.to_u16(), buf)?,
            RData::Https(svcb) => encode_svcb(svcb, RecordType::Https.to_u16(), buf)?,
            RData::Caa(caa) => encode_caa(caa, buf)?,
            RData::Tlsa(tlsa) => {
                buf.put_byte(tlsa.certificate_usage)?;
                buf.put_byte(tlsa.selector)?;
                buf.put_byte(tlsa.matching_type)?;
                buf.put(&tlsa.association_data)?;
            }
            RData::Unknown { data, .. } => buf.put(data)?,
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
fn encode_svcb(svcb: &SvcbRdata, rtype: u16, buf: &mut impl WireWrite) -> Result<()> {
    check_svcb_params(&svcb.params).map_err(|()| Error::InvalidRData { rtype })?;
    buf.put_u16(svcb.priority)?;
    encode_name(&svcb.target, buf)?;
    for param in &svcb.params {
        let len = u16::try_from(param.value.len()).map_err(|_| Error::MessageTooLong)?;
        buf.put_u16(param.key)?;
        buf.put_u16(len)?;
        buf.put(&param.value)?;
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
fn encode_caa(caa: &CaaRdata, buf: &mut impl WireWrite) -> Result<()> {
    if !is_valid_caa_tag(&caa.tag) {
        return Err(Error::InvalidRData {
            rtype: RecordType::Caa.to_u16(),
        });
    }
    buf.put_byte(caa.flags)?;
    buf.put_byte(caa.tag.len() as u8)?;
    buf.put(&caa.tag)?;
    buf.put(&caa.value)?;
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
mod typed_rdata_tests;
