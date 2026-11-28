use super::*;
use dns_lattice_model::{Class, Edns, Header, Name, Question, RData, ResourceRecord};

fn query() -> Message {
    Message {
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
            name: Name::from_ascii("example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    }
}
fn answer(query: &Message) -> Message {
    let mut answer = query.clone();
    answer.header.qr = true;
    answer.header.authoritative = true;
    answer.answers.push(ResourceRecord {
        name: query.questions[0].name.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 10,
        rdata: RData::A(std::net::Ipv4Addr::LOCALHOST),
    });
    answer.answers.push(ResourceRecord {
        name: query.questions[0].name.clone(),
        rtype: RecordType::Other(46),
        class: Class::In,
        ttl: 10,
        rdata: RData::Unknown {
            rtype: 46,
            data: vec![1],
        },
    });
    answer
}

#[test]
fn caps_ttl_reprojects_query_and_rejects_clock_rollback() {
    let cache = SecureCache::new(1);
    let query = query();
    cache.insert(&query, &answer(&query), 100, Instant::now(), 10);
    let mut current = query.clone();
    current.header.id = 5;
    current.header.authenticated_data = true;
    let hit = cache.get(&current, 101).unwrap();
    assert_eq!(hit.header.id, 5);
    assert!(hit.header.authenticated_data);
    assert!(!hit.header.authoritative);
    assert_eq!(hit.answers.len(), 1);
    assert!(hit.answers[0].ttl <= 9);
    assert!(cache.get(&query, 99).is_none());
    cache.insert(&query, &answer(&query), 100, Instant::now(), 10);
    assert!(cache.get(&query, 110).is_none());
}

#[test]
fn refuses_zero_ttl_cd_edns_and_disabled_cache() {
    let query = query();
    let cache = SecureCache::new(1);
    cache.insert(&query, &answer(&query), 100, Instant::now(), 0);
    assert!(cache.get(&query, 100).is_none());
    let disabled = SecureCache::new(0);
    disabled.insert(&query, &answer(&query), 100, Instant::now(), 10);
    assert!(disabled.get(&query, 100).is_none());
    let mut cd = query.clone();
    cd.header.checking_disabled = true;
    cache.insert(&cd, &answer(&cd), 100, Instant::now(), 10);
    assert!(cache.get(&cd, 100).is_none());
    let mut edns = query.clone();
    edns.set_edns(Some(Edns::new(1232)));
    cache.insert(&edns, &answer(&edns), 100, Instant::now(), 10);
    assert!(cache.get(&edns, 100).is_none());
}

#[test]
fn isolates_query_type_and_recursion_and_bounds_entry_count() {
    let cache = SecureCache::new(1);
    let a = query();
    cache.insert(&a, &answer(&a), 100, Instant::now(), 10);
    let mut other = a.clone();
    other.questions[0].qtype = RecordType::Aaaa;
    assert!(cache.get(&other, 100).is_none());
    let mut no_rd = a.clone();
    no_rd.header.recursion_desired = false;
    assert!(cache.get(&no_rd, 100).is_none());
    cache.insert(&no_rd, &answer(&no_rd), 100, Instant::now(), 10);
    assert!(cache.get(&a, 100).is_none());
    assert!(cache.get(&no_rd, 100).is_some());
}
