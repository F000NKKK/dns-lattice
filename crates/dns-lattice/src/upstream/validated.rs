//! Strict DNSSEC validation for direct positive trust-anchor-zone answers.

use super::{DEFAULT_EDNS_UDP_PAYLOAD_SIZE, IdCheck, UpstreamBackend, validate_response};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{
    Class, Edns, Message, Name, RecordType,
    dnssec::{Dnskey, crypto::SignatureVerifier, response::verify_direct_positive_with_chain_ttl},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

/// Source of Unix seconds used for DNSSEC signature validity checks.
pub trait UnixClock: Send + Sync {
    /// Returns Unix seconds or an error if the clock is unavailable.
    fn unix_seconds(&self) -> Result<u64>;
}

/// System wall clock for DNSSEC signature validity checks.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemUnixClock;
impl UnixClock for SystemUnixClock {
    fn unix_seconds(&self) -> Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|time| time.as_secs())
            .map_err(|_| Error::Dnssec("system clock is before the Unix epoch".into()))
    }
}

/// Validates direct positive answers at one explicitly trusted DNSKEY owner.
///
/// This intentionally narrow backend accepts only direct, non-wildcard
/// positive answers to queries at `anchor_zone`, signed by `anchor_key`.
/// It does not discover DNSKEY/DS records, follow delegations or aliases,
/// validate negative answers, manage trust anchors, or validate authority and
/// additional records. Unsupported or invalid answers fail closed. The
/// caller is responsible for the trust anchor, verifier and clock.
/// Wrap the entire upstream pool and do not register unvalidated sibling
/// backends if every response must be checked; transport failover can
/// otherwise select a different, unvalidated backend.
///
/// CD queries bypass validation and have AD cleared. Validated answers are
/// removed from the shared resolver cache until the cache supports validated
/// proof metadata. This wrapper performs no network I/O or task scheduling.
pub struct DirectAnchorBackend {
    upstream: Arc<dyn UpstreamBackend>,
    zone: Name,
    key: Vec<u8>,
    class: Class,
    verifier: Arc<dyn SignatureVerifier>,
    clock: Arc<dyn UnixClock>,
}

impl DirectAnchorBackend {
    /// Creates the wrapper around an upstream and a caller-trusted DNSKEY RDATA.
    pub fn new(
        upstream: Arc<dyn UpstreamBackend>,
        zone: Name,
        key: Vec<u8>,
        class: Class,
        verifier: Arc<dyn SignatureVerifier>,
        clock: Arc<dyn UnixClock>,
    ) -> Result<Self> {
        let parsed = Dnskey::parse(&key)
            .ok_or_else(|| Error::Dnssec("invalid trust-anchor DNSKEY".into()))?;
        if parsed.protocol() != 3 || parsed.flags() & 0x0100 == 0 {
            return Err(Error::Dnssec(
                "trust anchor is not a DNSSEC zone key".into(),
            ));
        }
        Ok(Self {
            upstream,
            zone,
            key,
            class,
            verifier,
            clock,
        })
    }
}

#[async_trait]
impl UpstreamBackend for DirectAnchorBackend {
    fn allows_shared_cache(&self) -> bool {
        false
    }

    async fn resolve(&self, query: &Message) -> Result<Message> {
        let [question] = query.questions.as_slice() else {
            return Err(Error::Dnssec("exactly one question is required".into()));
        };
        if question.name != self.zone || question.qclass != self.class {
            return Err(Error::Dnssec(
                "question is outside the direct trust-anchor scope".into(),
            ));
        }
        let client_edns = query
            .edns()
            .map_err(|error| Error::Dnssec(format!("invalid EDNS: {error}")))?;
        let wants_dnssec = client_edns.as_ref().is_some_and(Edns::dnssec_ok);
        if query.header.checking_disabled {
            let mut answer = self.upstream.resolve(query).await?;
            validate_response(query, &answer, IdCheck::Match)?;
            answer.header.authenticated_data = false;
            answer.header.checking_disabled = true;
            return Ok(answer);
        }
        let mut sent = query.clone();
        sent.header.checking_disabled = true;
        let mut edns = client_edns
            .clone()
            .unwrap_or_else(|| Edns::new(DEFAULT_EDNS_UDP_PAYLOAD_SIZE));
        edns.set_dnssec_ok(true);
        sent.set_edns(Some(edns));
        let mut answer = self.upstream.resolve(&sent).await?;
        validate_response(&sent, &answer, IdCheck::Match)?;
        let key = Dnskey::parse(&self.key)
            .ok_or_else(|| Error::Dnssec("invalid trust-anchor DNSKEY".into()))?;
        let now = self.clock.unix_seconds()? as u32;
        let ttl = verify_direct_positive_with_chain_ttl(
            &answer,
            question,
            &self.zone,
            &key,
            self.class,
            &[],
            &[],
            &[],
            self.verifier.as_ref(),
            now,
        )
        .map_err(|error| Error::Dnssec(error.to_string()))?;
        for record in &mut answer.answers {
            record.ttl = record.ttl.min(ttl);
        }
        if !wants_dnssec {
            answer
                .answers
                .retain(|record| record.rtype != RecordType::Other(46));
        }
        answer.authorities.clear();
        answer
            .additionals
            .retain(|record| record.rtype == RecordType::Other(41));
        if client_edns.is_none() {
            answer.set_edns(None);
        } else if let Ok(Some(mut response_edns)) = answer.edns() {
            response_edns.set_dnssec_ok(wants_dnssec);
            answer.set_edns(Some(response_edns));
        }
        answer.header.checking_disabled = false;
        answer.header.authenticated_data = query.header.authenticated_data || wants_dnssec;
        Ok(answer)
    }
}

#[cfg(all(test, feature = "dnssec-ring"))]
mod tests;
