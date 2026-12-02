//! Regression tests for Review findings: unsupported algorithm/digest and
//! wrong-signer mapping, RFC 4509 DS-digest preference, duplicate alias
//! rejection, chain-RRSIG TTL bounds and supplied-proof chain verification.

use super::fixture::{Chain, NOW, Party, message, name, run, signed_proof};
use crate::dnssec::Dnskey;
use crate::dnssec::crypto::{RingVerifier, Sha1Digest, Sha256Digest};
use crate::dnssec::nsec3::hash::RingSha1;
use crate::dnssec::validator::{
    NegativeProof, NsecNodata, ValidationEvidence, ValidationReason, ValidationResult,
    ValidationState, validate_response,
};
use crate::{Class, Question, RData, Rcode, RecordType, ResourceRecord};

fn question(owner: &str) -> Question {
    Question {
        name: name(owner),
        qtype: RecordType::A,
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

/// Runs a direct-anchor validation with both SHA-1 and SHA-256 available.
fn run_both_digests(
    response: &crate::Message,
    q: &Question,
    evidence: &ValidationEvidence<'_>,
    config: &crate::dnssec::config::DnssecConfig,
    proofs: Option<&NegativeProof<'_>>,
) -> ValidationResult {
    validate_response(
        response,
        q,
        evidence,
        proofs,
        config,
        &[&Sha256Digest, &Sha1Digest],
        &RingVerifier,
        &RingSha1,
        false,
    )
}

#[test]
fn unsupported_algorithm_is_indeterminate() {
    // The direct anchor key declares algorithm 16 (Ed448), which is not in the
    // accepted set. A matching answer signature reaches charge_key, which
    // rejects the algorithm before any crypto runs.
    let party = Party::new(70, "example");
    let q = question("www.example");
    let a = a_record(&q.name);
    let sig = party.sign(&q.name, 1, std::slice::from_ref(&a));
    let mut anchor_wire = party.wire.clone();
    anchor_wire[3] = 16;
    let anchor: &'static Dnskey<'static> = Box::leak(Box::new(
        Dnskey::parse(Box::leak(anchor_wire.into_boxed_slice())).unwrap(),
    ));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let ev = ValidationEvidence {
        chain: &[],
        anchor_key: anchor,
        anchor_zone: &party.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: NOW,
    };
    let result = run(&response, &q, &ev, &party.config(), None, false);
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::UnsupportedAlgorithm);
}

#[test]
fn unsupported_ds_digest_is_indeterminate() {
    let root = Party::new(71, "example");
    let child = Party::new(72, "child.example");
    // DS with digest type 3 (GOST) which is unsupported.
    let mut ds = root.ds_with_for(&child, 3, &Sha256Digest);
    if let RData::Unknown { data, .. } = &mut ds.rdata {
        data[3] = 3;
    }
    let chain = Chain::build_with_ds(&root, &child, vec![ds]);
    let steps = [chain.proof()];
    let root_key: Dnskey<'static> =
        Dnskey::parse(Box::leak(root.wire.clone().into_boxed_slice())).unwrap();
    let q = question("www.child.example");
    let a = a_record(&q.name);
    let sig = child.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let ev = ValidationEvidence {
        chain: &steps,
        anchor_key: &root_key,
        anchor_zone: &root.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[crate::dnssec::cache::DelegationSignatureTtls {
            ds: 100,
            dnskey: 100,
        }],
        now: NOW,
    };
    let result = run_both_digests(&response, &q, &ev, &root.config(), None);
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::UnsupportedDigest);
}

#[test]
fn wrong_signer_is_bogus() {
    let zone = Party::new(73, "example");
    let other = Party::new(74, "other");
    let q = question("www.example");
    let a = a_record(&q.name);
    let sig = other.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = zone.key();
    let result = run(
        &response,
        &q,
        &evidence(&zone, &key),
        &zone.config(),
        None,
        false,
    );
    // No signature by the trusted zone verifies; the answer is not Secure and
    // is not promoted to Insecure.
    assert_ne!(result.state, ValidationState::Secure);
    assert_ne!(result.state, ValidationState::Insecure);
}

#[test]
fn digest_preference_picks_sha256_over_sha1_regardless_of_order() {
    // Two DS records for one child: SHA-1 first, SHA-256 second. RFC 4509 §3
    // requires using the strongest supported digest, so a chain with both must
    // validate. Both digests are supplied to the validator.
    let root = Party::new(75, "example");
    let child = Party::new(76, "child.example");
    let sha1 = root.ds_with_for(&child, 1, &Sha1Digest);
    let sha256 = root.ds_for(&child);
    let chain = Chain::build_with_ds(&root, &child, vec![sha1, sha256]);
    let steps = [chain.proof()];
    let root_key: Dnskey<'static> =
        Dnskey::parse(Box::leak(root.wire.clone().into_boxed_slice())).unwrap();
    let q = question("www.child.example");
    let a = a_record(&q.name);
    let sig = child.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let ev = ValidationEvidence {
        chain: &steps,
        anchor_key: &root_key,
        anchor_zone: &root.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[crate::dnssec::cache::DelegationSignatureTtls {
            ds: 100,
            dnskey: 100,
        }],
        now: NOW,
    };
    let result = run_both_digests(&response, &q, &ev, &root.config(), None);
    assert_eq!(
        result.state,
        ValidationState::Secure,
        "reason={:?}",
        result.reason
    );
}

#[test]
fn duplicate_cname_alias_is_rejected() {
    let party = Party::new(77, "example");
    let q = question("alias.example");
    let first = ResourceRecord {
        name: q.name.clone(),
        rtype: RecordType::Cname,
        class: Class::In,
        ttl: 30,
        rdata: RData::Cname(name("a.example")),
    };
    let second = ResourceRecord {
        name: q.name.clone(),
        rtype: RecordType::Cname,
        class: Class::In,
        ttl: 30,
        rdata: RData::Cname(name("b.example")),
    };
    let sig = party.sign(&q.name, 5, std::slice::from_ref(&first));
    let response = message(&q, vec![first, second, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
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
fn positive_ttl_is_bounded_by_chain_signature_window() {
    // DS/DNSKEY chain signatures expire at NOW+5, the answer RRSIG at NOW+5 too;
    // the authenticated TTL must not exceed the chain window.
    let root = Party::new(78, "example");
    let child = Party::new(79, "child.example");
    let chain = Chain::build(&root, &child);
    let steps = [chain.proof()];
    let root_key: Dnskey<'static> =
        Dnskey::parse(Box::leak(root.wire.clone().into_boxed_slice())).unwrap();
    let q = question("www.child.example");
    let a = a_record(&q.name);
    // Answer signature valid long (expiry NOW+1000), but chain expires at 20.
    let sig = child.sign_window(&q.name, 1, std::slice::from_ref(&a), 10, 1015, 3);
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let ev = ValidationEvidence {
        chain: &steps,
        anchor_key: &root_key,
        anchor_zone: &root.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[crate::dnssec::cache::DelegationSignatureTtls {
            ds: 100,
            dnskey: 100,
        }],
        now: NOW,
    };
    let result = run(&response, &q, &ev, &root.config(), None, false);
    assert_eq!(
        result.state,
        ValidationState::Secure,
        "reason={:?}",
        result.reason
    );
    // Chain RRSIGs expire at 20, NOW=15 ⇒ remaining lifetime ≤ 5.
    assert!(result.authenticated_ttl.unwrap_or(0) <= 5);
}

#[test]
fn signed_proof_chain_is_verified_not_trusted() {
    // A proof carries its own `chain`; a bogus chain that does not connect to
    // the configured anchor must be rejected, not trusted because the NSEC is
    // signed by the right zone.
    let party = Party::new(80, "example");
    let impostor = Party::new(81, "child.example");
    let q = Question {
        name: name("www.example"),
        qtype: RecordType::Aaaa,
        qclass: Class::In,
    };
    let nsec = ResourceRecord {
        name: q.name.clone(),
        rtype: RecordType::Other(47),
        class: Class::In,
        ttl: 60,
        rdata: RData::Unknown {
            rtype: 47,
            data: super::fixture::nsec_rdata(&name("z.example"), &[1, 46, 47]),
        },
    };
    let (rrset, sigs) = signed_proof(&party, &q.name, vec![nsec]);
    // A step whose child zone is the impostor; its parent key is not the
    // configured anchor, so chain verification must fail.
    let mut chain = Chain::build(&party, &impostor);
    chain.parent_key = root_key(&Party::new(82, "example"));
    let steps = [chain.proof()];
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
    let proof = NegativeProof::NsecNodata(NsecNodata {
        nsec: crate::dnssec::validator::SignedProof {
            chain: &steps,
            rrset: &rrset,
            signatures: &sigs,
        },
    });
    let response = message(&q, Vec::new(), vec![soa, soa_sig], Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        Some(&proof),
        false,
    );
    assert_ne!(result.state, ValidationState::Secure);
    assert_ne!(result.state, ValidationState::Insecure);
}

fn root_key(party: &Party) -> Dnskey<'static> {
    Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap()
}
