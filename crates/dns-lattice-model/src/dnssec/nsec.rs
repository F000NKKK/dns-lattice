//! NSEC wire data and canonical DNS-name intervals.
//!
//! These helpers do not authenticate NSEC records or establish absence of a
//! name or type. Callers must verify signatures, zone authority, delegation
//! and wildcard proofs before treating an NSEC record as evidence.

use std::cmp::Ordering;

use super::{
    Dnskey, Rrsig,
    crypto::{DsDigest, SignatureVerifier},
    delegation::{DelegationProof, PositiveAnswerError, PositiveAnswerProof},
};
use crate::{Class, Name, RData, RecordType, ResourceRecord};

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

/// A direct, exact-owner NSEC NODATA proof and its positive DNSSEC chain.
///
/// The caller must establish all zone cuts and the signing zone's authority.
/// This does not validate NXDOMAIN, wildcard expansion, alias chains or
/// unsigned delegations.
#[derive(Clone, Copy)]
pub struct NodataProof<'a> {
    /// Supplied delegations from the anchor to the NSEC signing zone.
    pub chain: &'a [DelegationProof<'a>],
    /// Exact queried name and NSEC owner.
    pub query_name: &'a Name,
    /// Queried type, for which the bitmap must have no bit set.
    pub query_type: RecordType,
    /// The single NSEC record at the exact queried name.
    pub nsec_rrset: &'a [ResourceRecord],
    /// One signature covering the NSEC RRset.
    pub signature: &'a Rrsig<'a>,
}

/// Why an exact-owner NSEC NODATA proof failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodataError {
    /// The requested type cannot be checked by this direct NODATA helper.
    UnsupportedQuery,
    /// The NSEC RRset is missing, malformed, or not a singleton.
    InvalidNsec,
    /// The NSEC RRset or supplied chain did not authenticate.
    Authentication(PositiveAnswerError),
    /// The bitmap contains the requested type or a CNAME.
    TypeExists,
    /// The owner may be a delegation; unsigned delegation needs separate proof.
    DelegationUnsupported,
}

impl std::fmt::Display for NodataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC NODATA proof failed: {self:?}")
    }
}
impl std::error::Error for NodataError {}

impl NodataProof<'_> {
    /// Verifies the signed NSEC and checks its exact-owner type bitmap.
    ///
    /// The caller must authenticate the supplied trust anchor, establish
    /// every zone cut and final zone authority, and use trusted crypto
    /// backends. The helper deliberately rejects delegation-point NSEC and
    /// wildcard signatures; it does not evaluate response RCODE, aliases,
    /// SOA negative-cache TTLs, NSEC3 or wildcard denial proofs.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<(), NodataError> {
        let nsec = self.authenticate(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )?;
        if nsec.contains_type(self.query_type.to_u16()) || nsec.contains_type(5) {
            return Err(NodataError::TypeExists);
        }
        if nsec.contains_type(2) && !nsec.contains_type(6) {
            return Err(NodataError::DelegationUnsupported);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn authenticate<'a>(
        &'a self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<Nsec<'a>, NodataError> {
        let qtype = self.query_type.to_u16();
        if qtype == 0 || qtype == 41 || (249..=255).contains(&qtype) {
            return Err(NodataError::UnsupportedQuery);
        }
        let [record] = self.nsec_rrset else {
            return Err(NodataError::InvalidNsec);
        };
        let RData::Unknown { rtype: 47, data } = &record.rdata else {
            return Err(NodataError::InvalidNsec);
        };
        let nsec = Nsec::parse(data).ok_or(NodataError::InvalidNsec)?;
        if !nsec.contains_type(46) || !nsec.contains_type(47) {
            return Err(NodataError::InvalidNsec);
        }
        PositiveAnswerProof {
            chain: self.chain,
            query_name: self.query_name,
            query_type: RecordType::Other(47),
            rrset: self.nsec_rrset,
            signature: self.signature,
        }
        .verify(
            anchor_zone,
            anchor_key,
            anchor_class,
            digests,
            verifier,
            now,
        )
        .map_err(NodataError::Authentication)?;
        let zone = self
            .chain
            .last()
            .expect("verified chain is nonempty")
            .child_zone;
        if !nsec.next_name().ends_with(zone) {
            return Err(NodataError::InvalidNsec);
        }
        Ok(nsec)
    }
}

/// An exact-owner signed NSEC proof that a delegation has no DS record.
///
/// The caller must authenticate the supplied anchor, establish all prior
/// zone cuts and final parent-zone authority, and evaluate the full DNS
/// response and negative-cache lifetime separately.
pub struct InsecureDelegationProof<'a> {
    /// NSEC input whose query type must be DS (43).
    pub nsec: NodataProof<'a>,
}

/// Failure to prove an unsigned delegation using exact-owner NSEC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsecureDelegationError {
    /// Input was not a DS query below the authenticated parent zone.
    InvalidQuery,
    /// NSEC or its supplied positive chain failed authentication.
    Authentication(NodataError),
    /// Bitmap does not establish a delegation with absent DS and SOA.
    InvalidBitmap,
}

impl std::fmt::Display for InsecureDelegationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC insecure delegation proof failed: {self:?}")
    }
}
impl std::error::Error for InsecureDelegationError {}

impl InsecureDelegationProof<'_> {
    /// Verifies one signed, exact-owner NSEC proof of an unsigned delegation.
    ///
    /// Requires NS, rejects SOA, DS, CNAME and DNAME, and checks that the
    /// delegation name is strictly below the authenticated parent. This does
    /// not handle NSEC3 opt-out, wildcard proofs, trust-anchor maintenance,
    /// full response validation or cache lifetimes. It does not perform I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<(), InsecureDelegationError> {
        if self.nsec.query_type.to_u16() != 43 {
            return Err(InsecureDelegationError::InvalidQuery);
        }
        let nsec = self
            .nsec
            .authenticate(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(InsecureDelegationError::Authentication)?;
        let parent = self
            .nsec
            .chain
            .last()
            .expect("verified chain is nonempty")
            .child_zone;
        if self.nsec.query_name == parent {
            return Err(InsecureDelegationError::InvalidQuery);
        }
        if !nsec.contains_type(2) || [5, 6, 39, 43].into_iter().any(|ty| nsec.contains_type(ty)) {
            return Err(InsecureDelegationError::InvalidBitmap);
        }
        Ok(())
    }
}

/// NSEC evidence for NXDOMAIN when the closest encloser is the zone apex.
///
/// Both NSEC inputs must be owned by the supplied positive chain's final
/// zone and signed by it. They may refer to the same NSEC RRset. The caller
/// remains responsible for authenticating the anchor, verifying every zone
/// cut and the final zone's authority, and interpreting the full response.
pub struct ApexNxdomainProof<'a> {
    /// The name whose nonexistence is checked.
    pub query_name: &'a Name,
    /// Signed NSEC whose open interval covers the next-closer name.
    pub next_closer: NodataProof<'a>,
    /// Signed NSEC whose open interval covers the apex wildcard.
    pub wildcard: NodataProof<'a>,
}

/// Failure to validate the restricted apex-closest-encloser NXDOMAIN case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApexNxdomainError {
    /// The query or NSEC inputs do not describe the supported case.
    InvalidInput,
    /// An NSEC RRset or its supplied chain failed authentication.
    Authentication(NodataError),
    /// An NSEC interval does not cover the name it must deny.
    NotCovered,
    /// A next owner lies below the denied name, which may be an empty nonterminal.
    EmptyNonterminalUnsupported,
}

impl std::fmt::Display for ApexNxdomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC apex NXDOMAIN proof failed: {self:?}")
    }
}
impl std::error::Error for ApexNxdomainError {}

impl ApexNxdomainProof<'_> {
    /// Checks signed NSEC coverage of the next-closer name and apex wildcard.
    ///
    /// This deliberately supports only a zone apex as closest encloser and
    /// rejects potentially existing empty nonterminals. It does not verify
    /// response RCODE, SOA/negative TTL, NSEC3, aliases or zone cuts; the
    /// caller must establish those facts before using the result. Both NSEC
    /// proofs must terminate in the same authenticated zone and DNS class.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        anchor_zone: &Name,
        anchor_key: &Dnskey<'_>,
        anchor_class: Class,
        digests: &[&dyn DsDigest],
        verifier: &(impl SignatureVerifier + ?Sized),
        now: u32,
    ) -> Result<(), ApexNxdomainError> {
        if self.next_closer.query_type.to_u16() != 47 || self.wildcard.query_type.to_u16() != 47 {
            return Err(ApexNxdomainError::InvalidInput);
        }
        let next = self
            .next_closer
            .authenticate(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(ApexNxdomainError::Authentication)?;
        let wildcard = self
            .wildcard
            .authenticate(
                anchor_zone,
                anchor_key,
                anchor_class,
                digests,
                verifier,
                now,
            )
            .map_err(ApexNxdomainError::Authentication)?;
        let zone = self
            .next_closer
            .chain
            .last()
            .expect("verified chain is nonempty")
            .child_zone;
        let other_zone = self
            .wildcard
            .chain
            .last()
            .expect("verified chain is nonempty")
            .child_zone;
        if zone != other_zone
            || !self.query_name.ends_with(zone)
            || self.query_name.label_count() <= zone.label_count()
        {
            return Err(ApexNxdomainError::InvalidInput);
        }
        let offset = self.query_name.label_count() - zone.label_count() - 1;
        let next_closer = Name(self.query_name.0[offset..].to_vec());
        let mut wildcard_labels = vec![vec![b'*']];
        wildcard_labels.extend(zone.0.iter().cloned());
        let wildcard_name = Name(wildcard_labels);
        crate::message::encode_name(&wildcard_name, &mut Vec::new())
            .map_err(|_| ApexNxdomainError::InvalidInput)?;
        if !next.covers_name(self.next_closer.query_name, &next_closer)
            || !wildcard.covers_name(self.wildcard.query_name, &wildcard_name)
        {
            return Err(ApexNxdomainError::NotCovered);
        }
        if next.next_name().ends_with(&next_closer)
            || wildcard.next_name().ends_with(&wildcard_name)
        {
            return Err(ApexNxdomainError::EmptyNonterminalUnsupported);
        }
        Ok(())
    }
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
