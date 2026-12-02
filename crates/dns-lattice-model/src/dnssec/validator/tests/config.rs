//! Configuration: NSEC3 limits and per-validation budgets.

use super::fixture::{Chain, Party, message, name, run};
use crate::dnssec::config::{
    ConfigError, DEFAULT_MAX_DNSSEC_BYTES, DEFAULT_MAX_DNSSEC_RECORDS, DEFAULT_MAX_WORK_UNITS,
    DEFAULT_NSEC3_ITERATIONS,
};
use crate::dnssec::validator::{ValidationEvidence, ValidationReason, ValidationState};
use crate::{Class, Question, RData, Rcode, RecordType, ResourceRecord};

#[test]
fn new_config_uses_documented_defaults() {
    let party = Party::new(1, "example");
    let config = party.config();
    assert_eq!(config.nsec3_iterations, DEFAULT_NSEC3_ITERATIONS);
    assert_eq!(config.nsec3_iterations, 100);
    assert_eq!(config.max_records, DEFAULT_MAX_DNSSEC_RECORDS);
    assert_eq!(config.max_records, 512);
    assert_eq!(config.max_bytes, DEFAULT_MAX_DNSSEC_BYTES);
    assert_eq!(config.max_bytes, 1_048_576);
    assert_eq!(config.max_work_units, DEFAULT_MAX_WORK_UNITS);
    assert_eq!(config.max_work_units, 4096);
}

#[test]
fn nsec3_iterations_accept_any_u16_without_a_ceiling() {
    let party = Party::new(1, "example");
    let config = party.config();
    for value in [0, 1, 100, 101, 500, 501, 1000, 65_535] {
        assert_eq!(
            config.clone().with_nsec3_iterations(value).nsec3_iterations,
            value
        );
    }
}

#[test]
fn budget_builders_reject_zero_and_accept_nonzero() {
    let party = Party::new(1, "example");
    let config = party.config();
    assert_eq!(
        config.clone().with_validation_record_budget(0),
        Err(ConfigError::ZeroBudget)
    );
    assert_eq!(
        config.clone().with_validation_byte_budget(0),
        Err(ConfigError::ZeroBudget)
    );
    assert_eq!(
        config.clone().with_validation_work_budget(0),
        Err(ConfigError::ZeroBudget)
    );
    let tuned = config
        .with_validation_record_budget(10)
        .unwrap()
        .with_validation_byte_budget(1024)
        .unwrap()
        .with_validation_work_budget(9)
        .unwrap();
    assert_eq!(
        (tuned.max_records, tuned.max_bytes, tuned.max_work_units),
        (10, 1024, 9)
    );
}

fn single_zone_positive(party: &Party) -> (Question, ResourceRecord, ResourceRecord) {
    let owner = name("www.example");
    let a = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 60,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let sig = party.sign(&owner, 1, std::slice::from_ref(&a));
    (
        Question {
            name: owner,
            qtype: RecordType::A,
            qclass: Class::In,
        },
        a,
        sig,
    )
}

fn base_evidence<'a>(
    _party: &'a Party,
    key: &'a crate::dnssec::Dnskey<'a>,
    zone: &'a crate::Name,
) -> ValidationEvidence<'a> {
    ValidationEvidence {
        chain: &[],
        anchor_key: key,
        anchor_zone: zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: super::fixture::NOW,
    }
}

#[test]
fn record_budget_boundary_is_value_and_value_plus_one() {
    let party = Party::new(2, "example");
    let (question, a, sig) = single_zone_positive(&party);
    let response = message(&question, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let evidence = base_evidence(&party, &key, &party.zone);
    // Two records are the minimum for an authenticated single RRset.
    for (limit, expected) in [
        (2usize, ValidationState::Secure),
        (1, ValidationState::Indeterminate),
    ] {
        let config = party.config().with_validation_record_budget(limit).unwrap();
        let result = run(&response, &question, &evidence, &config, None, false);
        assert_eq!(result.state, expected, "record budget {limit}");
    }
    let config = party.config().with_validation_record_budget(1).unwrap();
    let result = run(&response, &question, &evidence, &config, None, false);
    assert_eq!(result.reason, ValidationReason::BudgetExceeded);
}

#[test]
fn byte_budget_boundary_is_value_and_value_plus_one() {
    let party = Party::new(3, "example");
    let (question, a, sig) = single_zone_positive(&party);
    let response = message(&question, vec![a.clone(), sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let evidence = base_evidence(&party, &key, &party.zone);
    let needed = match &a.rdata {
        RData::A(_) => 4,
        _ => unreachable!(),
    };
    for (limit, expected) in [
        (needed, ValidationState::Secure),
        (needed - 1, ValidationState::Indeterminate),
    ] {
        let config = party.config().with_validation_byte_budget(limit).unwrap();
        let result = run(&response, &question, &evidence, &config, None, false);
        assert_eq!(result.state, expected, "byte budget {limit}");
    }
}

#[test]
fn work_budget_boundary_admits_one_verification_only() {
    let party = Party::new(4, "example");
    let (question, a, sig) = single_zone_positive(&party);
    let response = message(&question, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let evidence = base_evidence(&party, &key, &party.zone);
    let secure_at = party.config().with_validation_work_budget(1).unwrap();
    assert_eq!(
        run(&response, &question, &evidence, &secure_at, None, false).state,
        ValidationState::Secure
    );
    // Zero would be a configuration error (rejected earlier); a budget of one
    // verification is exactly enough for a direct-anchor single answer.
    let _ = Chain::build(&party, &Party::new(5, "child.example"));
}
