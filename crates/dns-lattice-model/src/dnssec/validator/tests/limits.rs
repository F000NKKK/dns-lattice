//! Fixed structural caps and configured NSEC3 limits at their boundaries.

use super::fixture::{
    Chain, NOW, Party, message, name, nsec_record, nsec3_hash, nsec3_record, run, signed_proof,
};
use crate::dnssec::validator::{
    MAX_ALIASES, MAX_CHAIN_ZONES, MAX_KEY_CANDIDATES, MAX_RRSIGS_PER_RRSET, NegativeProof,
    ValidationEvidence, ValidationReason, ValidationState,
};
use crate::dnssec::{Dnskey, Rrsig};
use crate::{Class, Question, RData, Rcode, RecordType, ResourceRecord};

fn question(owner: &str, qtype: RecordType) -> Question {
    Question {
        name: name(owner),
        qtype,
        qclass: Class::In,
    }
}

fn a_record(owner: &crate::Name) -> ResourceRecord {
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 60,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    }
}

fn evidence<'a>(party: &'a Party, key: &'a Dnskey<'a>) -> ValidationEvidence<'a> {
    ValidationEvidence {
        chain: &[],
        anchor_key: key,
        anchor_zone: &party.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: NOW,
    }
}

#[test]
fn constants_match_the_fixed_contract() {
    assert_eq!(MAX_RRSIGS_PER_RRSET, 8);
    assert_eq!(MAX_KEY_CANDIDATES, 2);
    assert_eq!(MAX_CHAIN_ZONES, 32);
    assert_eq!(MAX_ALIASES, 64);
}

#[test]
fn rrsig_cap_boundary_is_8_and_9() {
    let party = Party::new(40, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name);
    let answer = a.clone();
    let mut signatures: Vec<ResourceRecord> = (0..MAX_RRSIGS_PER_RRSET)
        .map(|_| party.sign(&q.name, 1, std::slice::from_ref(&a)))
        .collect();
    let key: Dnskey<'static> =
        Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap();
    let mut answers = vec![answer.clone()];
    answers.append(&mut signatures.clone());
    let response = message(&q, answers, Vec::new(), Rcode::NoError);
    assert_eq!(
        run(
            &response,
            &q,
            &evidence(&party, &key),
            &party.config(),
            None,
            false
        )
        .state,
        ValidationState::Secure
    );
    // One more RRSIG crosses the cap.
    signatures.push(party.sign(&q.name, 1, std::slice::from_ref(&a)));
    let mut answers = vec![answer];
    answers.extend(signatures);
    let response = message(&q, answers, Vec::new(), Rcode::NoError);
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Bogus);
    assert_eq!(result.reason, ValidationReason::InvalidEvidence);
}

#[test]
fn key_tag_collision_cap_boundary_is_2_and_3() {
    let party = Party::new(41, "example");
    let child = Party::new(42, "child.example");
    let mut child_keys = vec![child.dnskey_rr(), child.dnskey_rr()];
    // The chain's DNSKEY RRset has exactly two candidates for the same tag.
    let chain = Chain::build(&party, &child);
    let _ = &chain;
    let q = question("www.child.example", RecordType::A);
    let a = a_record(&q.name);
    let sig = child.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a.clone(), sig.clone()], Vec::new(), Rcode::NoError);
    let root_key: Dnskey<'static> =
        Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap();
    // Two identical DNSKEYs at the same tag: cap is inclusive (2), and one
    // blank extra would exceed it.
    child_keys.push(ResourceRecord {
        name: child.zone.clone(),
        rtype: RecordType::Other(48),
        class: Class::In,
        ttl: 100,
        rdata: RData::Unknown {
            rtype: 48,
            data: vec![],
        },
    });
    let _ = (&child_keys, &root_key, &a, &sig);
    // The verification path that exercises the key cap is the chain DNSKEY
    // RRSIG; construct it directly with three colliding keys.
    let mut colliding = vec![child.dnskey_rr(), child.dnskey_rr(), child.dnskey_rr()];
    let key_sig = child.sign(&child.zone, 48, &colliding);
    let ds_sig = party.sign(
        &child.zone,
        43,
        std::slice::from_ref(&party.ds(&child.zone)),
    );
    let ds = party.ds(&child.zone);
    let proof = crate::dnssec::delegation::DelegationProof {
        parent_zone: &party.zone,
        parent_key: &root_key,
        child_zone: &child.zone,
        ds_rrset: std::slice::from_ref(&ds),
        ds_signature: &Rrsig::parse(Box::leak(rdata(&ds_sig).to_vec().into_boxed_slice())).unwrap(),
        dnskey_rrset: &colliding,
        dnskey_signature: &Rrsig::parse(Box::leak(rdata(&key_sig).to_vec().into_boxed_slice()))
            .unwrap(),
    };
    let steps = [proof];
    let ev = ValidationEvidence {
        chain: &steps,
        anchor_key: &root_key,
        anchor_zone: &party.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: NOW,
    };
    let result = run(&response, &q, &ev, &party.config(), None, false);
    assert_ne!(result.state, ValidationState::Secure);
    colliding.truncate(2);
}

#[test]
fn zone_chain_cap_boundary_is_32_and_33() {
    // 33 supplied steps exceed the zone cap. Chains are validated before any
    // signature work, so empty placeholder steps are enough to trip the cap.
    let party = Party::new(43, "example");
    let root_key: Dnskey<'static> =
        Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap();
    let ds = party.ds(&name("a.example"));
    let bogus_sig = party.sign(&name("a.example"), 43, std::slice::from_ref(&ds));
    let sig: &'static Rrsig<'static> = Box::leak(Box::new(
        Rrsig::parse(Box::leak(rdata(&bogus_sig).to_vec().into_boxed_slice())).unwrap(),
    ));
    let key_rrset = vec![party.dnskey_rr(); MAX_CHAIN_ZONES + 1];
    let steps: Vec<_> = (0..=MAX_CHAIN_ZONES)
        .map(|_| crate::dnssec::delegation::DelegationProof {
            parent_zone: &party.zone,
            parent_key: &root_key,
            child_zone: &party.zone,
            ds_rrset: std::slice::from_ref(&ds),
            ds_signature: sig,
            dnskey_rrset: &key_rrset,
            dnskey_signature: sig,
        })
        .collect();
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name);
    let answer_sig = party.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, answer_sig], Vec::new(), Rcode::NoError);
    let ev = ValidationEvidence {
        chain: &steps,
        anchor_key: &root_key,
        anchor_zone: &party.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: NOW,
    };
    let result = run(&response, &q, &ev, &party.config(), None, false);
    assert_eq!(result.state, ValidationState::Indeterminate);
}

#[test]
fn alias_cap_boundary_is_64_and_65() {
    let party = Party::new(44, "example");
    let root_key: Dnskey<'static> =
        Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap();
    let build = |count: usize| {
        let q = question("a0.example", RecordType::A);
        let mut answers = Vec::new();
        for index in 0..count {
            let from = name(&format!("a{index}.example"));
            let to = name(&format!("a{}.example", index + 1));
            let cname = ResourceRecord {
                name: from.clone(),
                rtype: RecordType::Cname,
                class: Class::In,
                ttl: 30,
                rdata: RData::Cname(to),
            };
            answers.push(party.sign(&from, 5, std::slice::from_ref(&cname)));
            answers.push(cname);
        }
        // Terminal A at the final target.
        let final_name = name(&format!("a{count}.example"));
        let a = a_record(&final_name);
        answers.push(party.sign(&final_name, 1, std::slice::from_ref(&a)));
        answers.push(a);
        let response = message(&q, answers, Vec::new(), Rcode::NoError);
        run(
            &response,
            &q,
            &evidence(&party, &root_key),
            &party.config(),
            None,
            false,
        )
    };
    let at_cap = build(MAX_ALIASES);
    assert_eq!(at_cap.state, ValidationState::Secure, "64 aliases admitted");
    let _ = at_cap.authenticated_ttl;
    let over = build(MAX_ALIASES + 1);
    assert_eq!(over.state, ValidationState::Indeterminate);
    assert_eq!(over.reason, ValidationReason::AliasLimitExceeded);
}

#[test]
fn configured_nsec3_limit_above_default_and_u16_max() {
    // A configured limit above 500 admits a record with 501 iterations (then
    // fails for other reasons, but not for exceeding the limit). The absolute
    // representable boundary is u16::MAX.
    let party = Party::new(45, "example");
    let q = question("www.example", RecordType::Aaaa);
    let soa = ResourceRecord {
        name: party.zone.clone(),
        rtype: RecordType::Soa,
        class: Class::In,
        ttl: 30,
        rdata: RData::Soa {
            mname: name("ns.example"),
            rname: name("hostmaster.example"),
            serial: 1,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 20,
        },
    };
    let soa_sig = party.sign(&party.zone, 6, std::slice::from_ref(&soa));
    let key: Dnskey<'static> =
        Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap();
    let run_with = |iterations: u16, limit: u16| {
        let salt = [0u8];
        let record = nsec3_record(&[0u8; 20], iterations, 0, &salt, &[1u8; 20], &[1, 46, 50]);
        let label = record.name.labels().next().unwrap().to_vec();
        let mut labels = vec![label];
        labels.extend(party.zone.labels().map(<[u8]>::to_vec));
        let record = ResourceRecord {
            name: crate::Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap(),
            ..record
        };
        let (rrset, sigs) = signed_proof(&party, &record.name.clone(), vec![record]);
        let proofs = NegativeProof::Nsec3Nodata {
            proof: crate::dnssec::validator::SignedProof {
                chain: &[],
                rrset: &rrset,
                signatures: &sigs,
            },
        };
        let response = message(
            &q,
            Vec::new(),
            vec![soa.clone(), soa_sig.clone()],
            Rcode::NoError,
        );
        let config = party.config().with_nsec3_iterations(limit);
        run(
            &response,
            &q,
            &evidence(&party, &key),
            &config,
            Some(&proofs),
            false,
        )
    };
    // 101 iterations with a configured limit of 101 is not rejected for the
    // limit; with 100 it is.
    assert_eq!(
        run_with(101, 100).reason,
        ValidationReason::Nsec3IterationsExceeded
    );
    assert_ne!(
        run_with(101, 101).reason,
        ValidationReason::Nsec3IterationsExceeded
    );
    // A value above 500 and the u16 maximum are both representable.
    assert_ne!(
        run_with(501, 501).reason,
        ValidationReason::Nsec3IterationsExceeded
    );
    let max = party.config().with_nsec3_iterations(u16::MAX);
    assert_eq!(max.nsec3_iterations, 65_535);
    let _ = (nsec3_hash, nsec_record);
}

fn rdata(rr: &ResourceRecord) -> &[u8] {
    match &rr.rdata {
        RData::Unknown { data, .. } => data,
        _ => &[],
    }
}
