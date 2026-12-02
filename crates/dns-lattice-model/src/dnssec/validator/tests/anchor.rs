//! Trust-anchor start-up and outcome-mapping checks via the public API.

use super::fixture::{NOW, Party, message, name, run};
use crate::dnssec::anchors::TrustAnchorSet;
use crate::dnssec::crypto::{RingVerifier, Sha256Digest};
use crate::dnssec::validator::{
    ValidationEvidence, ValidationReason, ValidationState, verify_anchored_rrset,
};
use crate::{Class, Question, RData, Rcode, RecordType, ResourceRecord};

#[test]
fn anchored_dnskey_rrset_verifies_with_the_bundled_anchor() {
    let party = Party::new(50, "example");
    let dnskey = party.dnskey_rr();
    let signature = party.sign(&party.zone, 48, std::slice::from_ref(&dnskey));
    let anchors = TrustAnchorSet::new(vec![party.anchor()]).unwrap();
    let config = party.config();
    let result = verify_anchored_rrset(
        &anchors,
        &RingVerifier,
        &party.zone,
        std::slice::from_ref(&dnskey),
        std::slice::from_ref(&signature),
        &[&Sha256Digest],
        &config,
        NOW,
    );
    assert_eq!(
        result.state,
        ValidationState::Secure,
        "reason={:?}",
        result.reason
    );
    assert!(result.authenticated_ttl.is_some());
}

#[test]
fn anchored_dnskey_rrset_with_wrong_key_is_not_secure() {
    let party = Party::new(51, "example");
    let other = Party::new(52, "example");
    let dnskey = party.dnskey_rr();
    let signature = other.sign(&party.zone, 48, std::slice::from_ref(&dnskey));
    let anchors = TrustAnchorSet::new(vec![party.anchor()]).unwrap();
    let result = verify_anchored_rrset(
        &anchors,
        &RingVerifier,
        &party.zone,
        std::slice::from_ref(&dnskey),
        std::slice::from_ref(&signature),
        &[&Sha256Digest],
        &party.config(),
        NOW,
    );
    assert_ne!(result.state, ValidationState::Secure);
}

#[test]
fn checking_disabled_query_bypasses_validation() {
    let party = Party::new(53, "example");
    let owner = name("www.example");
    let a = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl: 60,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    };
    let signature = party.sign(&owner, 1, std::slice::from_ref(&a));
    let q = Question {
        name: owner,
        qtype: RecordType::A,
        qclass: Class::In,
    };
    let response = message(&q, vec![a, signature], Vec::new(), Rcode::NoError);
    let key = party.key();
    let evidence = ValidationEvidence {
        chain: &[],
        anchor_key: &key,
        anchor_zone: &party.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: NOW,
    };
    // A CD=1 query never produces a Secure result, even when the data is valid.
    let result = run(&response, &q, &evidence, &party.config(), None, true);
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::CheckingDisabled);
    assert_eq!(result.authenticated_ttl, None);
}

#[test]
fn unsupported_question_type_is_indeterminate() {
    let party = Party::new(54, "example");
    let key = party.key();
    for qtype in [RecordType::Other(255), RecordType::Other(46)] {
        let q = Question {
            name: name("www.example"),
            qtype,
            qclass: Class::In,
        };
        let response = message(&q, Vec::new(), Vec::new(), Rcode::NoError);
        let evidence = ValidationEvidence {
            chain: &[],
            anchor_key: &key,
            anchor_zone: &party.zone,
            anchor_class: Class::In,
            chain_signature_ttls: &[],
            now: NOW,
        };
        let result = run(&response, &q, &evidence, &party.config(), None, false);
        assert_eq!(result.state, ValidationState::Indeterminate, "{qtype:?}");
    }
}
