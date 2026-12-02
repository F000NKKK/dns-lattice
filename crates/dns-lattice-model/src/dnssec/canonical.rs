//! DNSSEC canonical name and RDATA encoding used by RRSIG signed data.
//!
//! These helpers implement the canonical wire form defined by RFC 4034 §6
//! for the model's supported record types. They are crate-private and are
//! only meaningful in the context of signature verification.

use super::{dname, nsec, nsec3};
use crate::{Name, RData};

/// Why a DNSSEC RRset cannot be converted to supported canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalError {
    /// The RRset contains no records.
    EmptySet,
    /// RRSIG label count exceeds the owner label count.
    InvalidLabels,
    /// A record's owner, class, type or data does not match the RRset.
    InvalidRecord,
    /// The raw record type needs canonicalization not implemented here.
    UnsupportedType,
    /// Encoded record data exceeds the DNS RDLENGTH limit.
    DataTooLong,
}

impl std::fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC canonicalization failed: {self:?}")
    }
}
impl std::error::Error for CanonicalError {}

pub(crate) fn canonical_name(name: &Name, output: &mut Vec<u8>) {
    for label in name.labels() {
        output.push(label.len() as u8);
        output.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    output.push(0);
}

pub(super) fn canonical_rdata(rdata: &RData, output: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match rdata {
        RData::Cname(name) | RData::Ptr(name) | RData::Ns(name) => canonical_name(name, output),
        RData::Mx {
            preference,
            exchange,
        } => {
            output.extend_from_slice(&preference.to_be_bytes());
            canonical_name(exchange, output);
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
            canonical_name(mname, output);
            canonical_name(rname, output);
            for field in [serial, refresh, retry, expire, minimum] {
                output.extend_from_slice(&field.to_be_bytes());
            }
        }
        RData::Unknown {
            rtype: 43 | 48,
            data,
        } => output.extend_from_slice(data),
        RData::Unknown { rtype: 39, data } => {
            let target = dname::DnameTarget::parse(data).ok_or(CanonicalError::InvalidRecord)?;
            canonical_name(target.name(), output);
        }
        RData::Unknown { rtype: 47, data } => {
            // RFC 6840 section 5.1 keeps the original case of the NSEC next
            // name; validate the uncompressed form and retain its bytes.
            nsec::Nsec::parse(data).ok_or(CanonicalError::InvalidRecord)?;
            output.extend_from_slice(data);
        }
        RData::Unknown { rtype: 50, data } => {
            nsec3::Nsec3::parse(data).ok_or(CanonicalError::InvalidRecord)?;
            output.extend_from_slice(data);
        }
        RData::Unknown { .. } => return Err(CanonicalError::UnsupportedType),
        RData::Svcb(svcb) | RData::Https(svcb) => {
            // RFC 9460 §2.2 / RFC 4034 §6.2: the TargetName is canonicalized
            // (lowercased); the priority and parameter octets are kept as encoded.
            output.extend_from_slice(&svcb.priority().to_be_bytes());
            canonical_name(svcb.target(), output);
            for param in svcb.params() {
                output.extend_from_slice(&param.key().to_be_bytes());
                output.extend_from_slice(&(param.value().len() as u16).to_be_bytes());
                output.extend_from_slice(param.value());
            }
        }
        other => other
            .encode(output)
            .map_err(|_| CanonicalError::InvalidRecord)?,
    }
    Ok(())
}
