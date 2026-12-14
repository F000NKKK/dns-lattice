use super::*;
use crate::{engine::Resolver, upstream::NameServerPool};
use dns_lattice_model::{
    Header, Opcode, Question, RData, Rcode, RecordType, ResourceRecord, SplitDnsPolicy,
    UpstreamGroupId,
    dnssec::{Rrsig, crypto::RingVerifier},
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

struct FixedClock;
impl UnixClock for FixedClock {
    fn unix_seconds(&self) -> Result<u64> {
        Ok(10)
    }
}
struct MutableClock(AtomicU64);
impl UnixClock for MutableClock {
    fn unix_seconds(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
#[derive(Clone)]
struct Backend {
    response: Message,
    calls: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<(bool, bool)>>>,
    tamper: Arc<AtomicBool>,
}
#[async_trait]
impl UpstreamBackend for Backend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().unwrap().push((
            query.header.checking_disabled,
            query.edns().unwrap().is_some_and(|e| e.dnssec_ok()),
        ));
        let mut response = self.response.clone();
        if self.tamper.load(Ordering::SeqCst) {
            response.answers[0].rdata = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99));
        }
        Ok(response)
    }
}

#[test]
fn validates_direct_answer_and_bypasses_shared_cache_without_tokio() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let pair = Ed25519KeyPair::from_seed_unchecked(&[14; 32]).unwrap();
    let mut key_wire = vec![1, 1, 3, 15];
    key_wire.extend_from_slice(pair.public_key().as_ref());
    let key = Dnskey::parse(&key_wire).unwrap();
    let zone = Name::from_ascii("example").unwrap();
    let query = Message {
        header: Header {
            id: 1,
            qr: false,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            authenticated_data: false,
            checking_disabled: false,
            rcode: Rcode::NoError,
        },
        questions: vec![Question {
            name: zone.clone(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    };
    let record = ResourceRecord {
        name: zone.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 100,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let mut sig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 1,
        original_ttl: 100,
        expiration: 20,
        inception: 1,
        key_tag: key.key_tag().unwrap(),
        signer: zone.clone(),
        signature: &[],
    };
    let signed = pair.sign(
        &sig.signed_data(&zone, Class::In, std::slice::from_ref(&record))
            .unwrap(),
    );
    sig.signature = signed.as_ref();
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&sig.type_covered.to_be_bytes());
    rdata.extend_from_slice(&[sig.algorithm, sig.labels]);
    rdata.extend_from_slice(&sig.original_ttl.to_be_bytes());
    rdata.extend_from_slice(&sig.expiration.to_be_bytes());
    rdata.extend_from_slice(&sig.inception.to_be_bytes());
    rdata.extend_from_slice(&sig.key_tag.to_be_bytes());
    rdata.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0]);
    rdata.extend_from_slice(sig.signature);
    let signature = ResourceRecord {
        name: zone.clone(),
        rtype: RecordType::Other(46),
        class: Class::In,
        ttl: 30,
        rdata: RData::Unknown {
            rtype: 46,
            data: rdata,
        },
    };
    let mut response = query.clone();
    response.header.qr = true;
    response.header.authenticated_data = true;
    response.answers = vec![record, signature];
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tamper = Arc::new(AtomicBool::new(false));
    let raw = Backend {
        response,
        calls: calls.clone(),
        seen: seen.clone(),
        tamper: tamper.clone(),
    };
    let cache_clock = Arc::new(MutableClock(AtomicU64::new(10)));
    let cached = DirectAnchorBackend::new(
        Arc::new(raw.clone()),
        zone.clone(),
        key_wire.clone(),
        Class::In,
        Arc::new(RingVerifier),
        cache_clock.clone(),
    )
    .unwrap()
    .with_cache(2);
    let cached_resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(UpstreamGroupId::new("cached"))
            .build(),
    )
    .backend(UpstreamGroupId::new("cached"), cached)
    .build();
    let validated = DirectAnchorBackend::new(
        Arc::new(raw),
        zone.clone(),
        key_wire,
        Class::In,
        Arc::new(RingVerifier),
        Arc::new(FixedClock),
    )
    .unwrap();
    let pool = NameServerPool::new(validated);
    assert!(!pool.allows_shared_cache());
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(UpstreamGroupId::new("g"))
            .build(),
    )
    .backend(UpstreamGroupId::new("g"), pool)
    .build();
    let first = crate::test_runtime::run(resolver.resolve(&query)).unwrap();
    assert!(!first.header.authenticated_data);
    assert_eq!(first.answers.len(), 1);
    assert!(first.answers[0].ttl <= 10);
    crate::test_runtime::run(resolver.resolve(&query)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_stats().entries(), 0);
    assert_eq!(*seen.lock().unwrap(), [(true, true), (true, true)]);
    let mut wants_ad = query.clone();
    wants_ad.header.authenticated_data = true;
    assert!(
        crate::test_runtime::run(resolver.resolve(&wants_ad))
            .unwrap()
            .header
            .authenticated_data
    );
    let mut wants_dnssec = query.clone();
    let mut edns = Edns::new(1232);
    edns.set_dnssec_ok(true);
    wants_dnssec.set_edns(Some(edns));
    let signed_answer = crate::test_runtime::run(resolver.resolve(&wants_dnssec)).unwrap();
    assert!(signed_answer.header.authenticated_data);
    assert_eq!(signed_answer.answers.len(), 2);
    let before = calls.load(Ordering::SeqCst);
    crate::test_runtime::run(cached_resolver.resolve(&query)).unwrap();
    let mut cached_query = query.clone();
    cached_query.header.id = 42;
    cached_query.header.authenticated_data = true;
    let hit = crate::test_runtime::run(cached_resolver.resolve(&cached_query)).unwrap();
    assert_eq!(hit.header.id, 42);
    assert!(hit.header.authenticated_data);
    assert!(hit.answers[0].ttl <= 10);
    assert_eq!(calls.load(Ordering::SeqCst), before + 1);
    cache_clock.0.store(9, Ordering::SeqCst);
    crate::test_runtime::run(cached_resolver.resolve(&query)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), before + 2);
    cache_clock.0.store(21, Ordering::SeqCst);
    assert!(matches!(
        crate::test_runtime::run(cached_resolver.resolve(&query)),
        Err(Error::Dnssec(_))
    ));
    tamper.store(true, Ordering::SeqCst);
    assert!(matches!(
        crate::test_runtime::run(resolver.resolve(&query)),
        Err(Error::Dnssec(_))
    ));
    let mut unchecked = query.clone();
    unchecked.header.checking_disabled = true;
    let unchecked = crate::test_runtime::run(resolver.resolve(&unchecked)).unwrap();
    assert!(!unchecked.header.authenticated_data);
    assert!(unchecked.header.checking_disabled);
}
