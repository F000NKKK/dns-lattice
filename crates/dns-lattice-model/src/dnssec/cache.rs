//! Cache lifetime calculation for authenticated negative responses.

use super::delegation::DelegationProof;
use crate::{RData, RecordType, ResourceRecord};

/// Received TTLs for the two signatures used in one delegation proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationSignatureTtls {
    /// Received TTL of the RRSIG over the DS RRset.
    pub ds: u32,
    /// Received TTL of the RRSIG over the child DNSKEY RRset.
    pub dnskey: u32,
}

/// Why the lifetime of an authenticated delegation chain cannot be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTtlError {
    /// The number of signature TTL pairs differs from the number of steps.
    SignatureCount,
    /// An RRset is empty or a signature is outside its validity window.
    InvalidStep,
}
impl std::fmt::Display for ChainTtlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC chain TTL failed: {self:?}")
    }
}
impl std::error::Error for ChainTtlError {}

/// Computes the tightest TTL across a previously authenticated positive chain.
///
/// Returns `Ok(None)` for an empty chain (the trusted anchor signs directly).
/// The caller must first verify the chain using exactly these records and
/// signatures, provide each signature's received TTL at the same instant,
/// and separately apply trust-anchor and answer/cache-policy limits. This
/// function checks neither signatures nor zone authority.
pub fn authenticated_chain_ttl(
    chain: &[DelegationProof<'_>],
    signature_ttls: &[DelegationSignatureTtls],
    now: u32,
) -> Result<Option<u32>, ChainTtlError> {
    if chain.len() != signature_ttls.len() {
        return Err(ChainTtlError::SignatureCount);
    }
    let mut minimum = None;
    for (step, ttls) in chain.iter().zip(signature_ttls) {
        let ds: Vec<_> = step.ds_rrset.iter().map(|rr| rr.ttl).collect();
        let keys: Vec<_> = step.dnskey_rrset.iter().map(|rr| rr.ttl).collect();
        let ds_ttl = step
            .ds_signature
            .authenticated_ttl(now, ttls.ds, &ds)
            .ok_or(ChainTtlError::InvalidStep)?;
        let key_ttl = step
            .dnskey_signature
            .authenticated_ttl(now, ttls.dnskey, &keys)
            .ok_or(ChainTtlError::InvalidStep)?;
        let step_ttl = ds_ttl.min(key_ttl);
        minimum = Some(minimum.map_or(step_ttl, |current: u32| current.min(step_ttl)));
    }
    Ok(minimum)
}

/// Returns a conservative negative-answer cache lifetime in seconds.
///
/// The SOA TTL and MINIMUM field bound negative caching (RFC 2308). The
/// caller supplies the already authenticated SOA lifetime and the remaining
/// lifetimes of **all** records and trust-chain material needed to establish
/// the negative answer, including signatures and denial proofs. All supplied
/// lifetimes must be measured at the same instant. An empty proof list, a
/// non-SOA record, or inconsistent SOA type and data returns `None`.
///
/// This function performs no authentication or response validation; the
/// caller must establish the SOA's authority, validate the entire proof and
/// apply any stricter local cache policy. A returned zero must not be cached.
pub fn authenticated_negative_ttl(
    soa: &ResourceRecord,
    authenticated_soa_ttl: u32,
    proof_ttls: &[u32],
) -> Option<u32> {
    if soa.rtype != RecordType::Soa {
        return None;
    }
    let RData::Soa { minimum, .. } = &soa.rdata else {
        return None;
    };
    Some(
        soa.ttl
            .min(*minimum)
            .min(authenticated_soa_ttl)
            .min(*proof_ttls.iter().min()?),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, Name};

    fn soa() -> ResourceRecord {
        ResourceRecord {
            name: Name::root(),
            rtype: RecordType::Soa,
            class: Class::In,
            ttl: 300,
            rdata: RData::Soa {
                mname: Name::root(),
                rname: Name::root(),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 200,
            },
        }
    }

    #[test]
    fn negative_ttl_is_limited_by_soa_and_all_proof_material() {
        let mut record = soa();
        assert_eq!(authenticated_negative_ttl(&record, 500, &[400]), Some(200));
        assert_eq!(authenticated_negative_ttl(&record, 120, &[400]), Some(120));
        assert_eq!(
            authenticated_negative_ttl(&record, 500, &[400, 70]),
            Some(70)
        );
        assert_eq!(authenticated_negative_ttl(&record, 500, &[0]), Some(0));
        assert_eq!(authenticated_negative_ttl(&record, 500, &[]), None);
        record.ttl = 30;
        assert_eq!(authenticated_negative_ttl(&record, 500, &[400]), Some(30));
        record.rtype = RecordType::A;
        assert_eq!(authenticated_negative_ttl(&record, 500, &[400]), None);
        record.rtype = RecordType::Soa;
        record.rdata = RData::A(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(authenticated_negative_ttl(&record, 500, &[400]), None);
    }

    #[test]
    fn chain_ttl_is_bounded_by_each_rrset_and_signature() {
        use crate::dnssec::{Dnskey, Rrsig};
        let zone = Name::root();
        let key = Dnskey::parse(&[1, 1, 3, 15, 1]).unwrap();
        let sig = Rrsig {
            type_covered: 43,
            algorithm: 15,
            labels: 0,
            original_ttl: 90,
            expiration: 200,
            inception: 100,
            key_tag: 0,
            signer: zone.clone(),
            signature: &[],
        };
        let ds = [ResourceRecord {
            name: zone.clone(),
            rtype: RecordType::Other(43),
            class: Class::In,
            ttl: 80,
            rdata: RData::Unknown {
                rtype: 43,
                data: vec![],
            },
        }];
        let keys = [ResourceRecord {
            name: zone.clone(),
            rtype: RecordType::Other(48),
            class: Class::In,
            ttl: 70,
            rdata: RData::Unknown {
                rtype: 48,
                data: vec![],
            },
        }];
        let step = DelegationProof {
            parent_zone: &zone,
            parent_key: &key,
            child_zone: &zone,
            ds_rrset: &ds,
            ds_signature: &sig,
            dnskey_rrset: &keys,
            dnskey_signature: &sig,
        };
        let ttls = [DelegationSignatureTtls { ds: 60, dnskey: 50 }];
        assert_eq!(authenticated_chain_ttl(&[step], &ttls, 110), Ok(Some(50)));
        assert_eq!(authenticated_chain_ttl(&[step], &ttls, 190), Ok(Some(10)));
        assert_eq!(
            authenticated_chain_ttl(&[step], &ttls, 201),
            Err(ChainTtlError::InvalidStep)
        );
        assert_eq!(
            authenticated_chain_ttl(&[step], &[], 110),
            Err(ChainTtlError::SignatureCount)
        );
        assert_eq!(authenticated_chain_ttl(&[], &[], 110), Ok(None));
        let empty = DelegationProof {
            ds_rrset: &[],
            ..step
        };
        assert_eq!(
            authenticated_chain_ttl(&[empty], &ttls, 110),
            Err(ChainTtlError::InvalidStep)
        );
    }
}
