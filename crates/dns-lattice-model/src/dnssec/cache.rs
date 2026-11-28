//! Cache lifetime calculation for authenticated negative responses.

use crate::{RData, RecordType, ResourceRecord};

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
}
