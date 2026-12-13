//! Positive answers: direct, CNAME, DNAME, wildcard and outcome mapping.

use super::fixture::{Chain, EXPIRATION, INCEPTION, NOW, Party, message, name, rdata, run};
use crate::dnssec::validator::{ValidationEvidence, ValidationReason, ValidationState};
use crate::{Class, Question, RData, Rcode, RecordType, ResourceRecord};

fn a_record(owner: &crate::Name, ttl: u32) -> ResourceRecord {
    ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::A,
        class: Class::In,
        ttl,
        rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    }
}

fn question(owner: &str, qtype: RecordType) -> Question {
    Question {
        name: name(owner),
        qtype,
        qclass: Class::In,
    }
}

fn evidence<'a>(party: &'a Party, key: &'a crate::dnssec::Dnskey<'a>) -> ValidationEvidence<'a> {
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
fn direct_positive_answer_is_secure_with_tightest_ttl() {
    let party = Party::new(10, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Secure);
    assert_eq!(result.reason, ValidationReason::Secure);
    // TTL = min(rrset 60, RRSIG 100, original 100, expiration-now 5) = 5.
    assert_eq!(result.authenticated_ttl, Some(5));
}

#[test]
fn expired_signature_is_bogus_not_secure() {
    let party = Party::new(11, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_window(&q.name, 1, std::slice::from_ref(&a), 1, 5, 2);
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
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
    assert_eq!(result.reason, ValidationReason::InvalidSignature);
}

#[test]
fn not_yet_valid_signature_is_bogus() {
    let party = Party::new(12, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_window(&q.name, 1, std::slice::from_ref(&a), 50, 60, 2);
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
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
}

#[test]
fn forged_signature_is_bogus() {
    let party = Party::new(13, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_forged(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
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
    assert_eq!(result.reason, ValidationReason::InvalidSignature);
}

#[test]
fn foreign_signer_is_bogus() {
    // A signature naming a zone the evidence does not authenticate is Bogus
    // (DL-A-33: wrong signer ⇒ Bogus), not Secure/Insecure/Indeterminate.
    let zone = Party::new(14, "example");
    let other = Party::new(15, "other");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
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
    assert_eq!(result.state, ValidationState::Bogus);
    assert_eq!(result.reason, ValidationReason::WrongSignerHint);
}

#[test]
fn missing_signature_is_indeterminate() {
    // No RRSIG at all is incomplete evidence, not Bogus.
    let zone = Party::new(16, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let bare = message(&q, vec![a], Vec::new(), Rcode::NoError);
    let key = zone.key();
    let result = run(
        &bare,
        &q,
        &evidence(&zone, &key),
        &zone.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Indeterminate);
}

#[test]
fn broken_chain_step_is_not_secure() {
    let root = Party::new(16, "example");
    let child = Party::new(17, "child.example");
    let chain = Chain::build(&root, &child);
    let mut broken = chain.proof();
    broken.dnskey_rrset = &[];
    let steps = [broken];
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = root.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = root.key();
    let ev = ValidationEvidence {
        chain: &steps,
        anchor_key: &key,
        anchor_zone: &root.zone,
        anchor_class: Class::In,
        chain_signature_ttls: &[],
        now: NOW,
    };
    let result = run(&response, &q, &ev, &root.config(), None, false);
    assert_eq!(result.state, ValidationState::Indeterminate);
}

#[test]
fn cname_chain_to_final_a_answer_is_secure() {
    let party = Party::new(18, "example");
    let q = question("alias.example", RecordType::A);
    let target = name("target.example");
    let cname = ResourceRecord {
        name: q.name.clone(),
        rtype: RecordType::Cname,
        class: Class::In,
        ttl: 30,
        rdata: RData::Cname(target.clone()),
    };
    let cname_sig = party.sign(&q.name, 5, std::slice::from_ref(&cname));
    let a = a_record(&target, 40);
    let a_sig = party.sign(&target, 1, std::slice::from_ref(&a));
    let response = message(
        &q,
        vec![cname, cname_sig, a, a_sig],
        Vec::new(),
        Rcode::NoError,
    );
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Secure);
    assert_eq!(result.authenticated_ttl, Some(5));
}

#[test]
fn cname_loop_is_bounded_not_hanging() {
    let party = Party::new(19, "example");
    let q = question("loop.example", RecordType::A);
    let cname = ResourceRecord {
        name: q.name.clone(),
        rtype: RecordType::Cname,
        class: Class::In,
        ttl: 30,
        rdata: RData::Cname(q.name.clone()),
    };
    let sig = party.sign(&q.name, 5, std::slice::from_ref(&cname));
    let response = message(&q, vec![cname, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Indeterminate);
}

#[test]
fn wildcard_expanded_answer_without_closer_proof_is_indeterminate() {
    // A wildcard-expanded answer (RRSIG labels < owner labels) must not be
    // Secure without the RFC 4035 §5.3.4 closer-match denial proof.
    let party = Party::new(20, "example");
    let q = question("foo.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_window(
        &q.name,
        1,
        std::slice::from_ref(&a),
        INCEPTION,
        EXPIRATION,
        1,
    );
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::IncompleteEvidence);
}

/// Builds an NSEC proof object for a wildcard closer test.
fn nsec_proof<'a>(
    rrset: &'a [crate::ResourceRecord],
    sigs: &'a [crate::ResourceRecord],
) -> crate::dnssec::validator::SignedProof<'a> {
    crate::dnssec::validator::SignedProof {
        chain: &[],
        rrset,
        signatures: sigs,
    }
}

#[test]
fn wildcard_expansion_labels_2_rfc_b6_is_secure() {
    // RFC 4035 Appendix B.6 shape: owner `a.z.w.example`, labels=2, source of
    // synthesis `*.w.example`, next closer `z.w.example`. The real zone has an
    // NSEC owner `*.w.example` whose interval reaches `zz.w.example`, which
    // covers the non-existent `z.w.example`; no NSEC for the wildcard source
    // itself is required.
    use super::fixture::{nsec_covering, signed_proof};
    use crate::dnssec::validator::{NegativeProof, NsecNxdomain, SignedProof};
    let party = Party::new(61, "example");
    let q = question("a.z.w.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_window(
        &q.name,
        1,
        std::slice::from_ref(&a),
        INCEPTION,
        EXPIRATION,
        2,
    );
    let owners = [name("*.w.example"), name("zz.w.example")];
    let next = nsec_covering(&party.zone, &owners, &name("z.w.example"), &[2, 6, 46, 47]);
    let (n_rr, n_sig) = signed_proof(&party, &next.name.clone(), vec![next]);
    // The wildcard slot is not used for expansion; reuse a valid NSEC.
    let other = nsec_covering(&party.zone, &owners, &name("zz.w.example"), &[2, 6, 46, 47]);
    let (o_rr, o_sig) = signed_proof(&party, &other.name.clone(), vec![other]);
    let proof = NegativeProof::NsecNxdomain(NsecNxdomain::Apex {
        next_closer: nsec_proof(&n_rr, &n_sig),
        wildcard: SignedProof {
            chain: &[],
            rrset: &o_rr,
            signatures: &o_sig,
        },
    });
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        Some(&proof),
        false,
    );
    assert_eq!(
        result.state,
        ValidationState::Secure,
        "reason={:?}",
        result.reason
    );
}

#[test]
fn wildcard_below_existing_closer_encloser_is_not_secure() {
    // Regression B: `*.example` (labels=1) used for `a.b.example` while
    // `b.example` exists. The true next closer is `b.example`; an existing
    // name can never be covered by an NSEC, so this must not be Secure.
    use super::fixture::{nsec_covering, signed_proof};
    use crate::dnssec::validator::{NegativeProof, NsecNxdomain, SignedProof};
    let party = Party::new(62, "example");
    let q = question("a.b.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_window(
        &q.name,
        1,
        std::slice::from_ref(&a),
        INCEPTION,
        EXPIRATION,
        1,
    );
    // A genuine zone where `b.example` exists (it owns its own NSEC, so no
    // interval can cover it) and `*.b.example` does not. The attacker supplies
    // the honest next-level NSEC owned by b.example; it cannot prove b.example
    // absent.
    let owners = [name("b.example"), name("z.example")];
    let wrong =
        super::fixture::nsec_record(&name("b.example"), &name("z.example"), &[1, 2, 46, 47]);
    let (n_rr, n_sig) = signed_proof(&party, &wrong.name.clone(), vec![wrong]);
    let dummy = nsec_covering(&party.zone, &owners, &name("z.example"), &[2, 6, 46, 47]);
    let (d_rr, d_sig) = signed_proof(&party, &dummy.name.clone(), vec![dummy]);
    let proof = NegativeProof::NsecNxdomain(NsecNxdomain::Apex {
        next_closer: nsec_proof(&n_rr, &n_sig),
        wildcard: SignedProof {
            chain: &[],
            rrset: &d_rr,
            signatures: &d_sig,
        },
    });
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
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

#[test]
fn wildcard_expansion_nsec3_rfc_5155_8_8_is_secure() {
    // RFC 5155 §8.8: an NSEC3 matching the closest encloser (`b.example`) and
    // an NSEC3 covering the next closer (`a.b.example`) authenticate a
    // labels-2 wildcard expansion; no wildcard-hash record is required.
    use super::fixture::{covering_interval, nsec3_hash, nsec3_record, signed_proof};
    use crate::dnssec::validator::{NegativeProof, Nsec3Proof, SignedProof};
    let party = Party::new(63, "example");
    let q = question("a.b.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign_window(
        &q.name,
        1,
        std::slice::from_ref(&a),
        INCEPTION,
        EXPIRATION,
        2,
    );
    let salt = [0x0c];
    let closest = name("b.example");
    let next_name = name("a.b.example");
    let e_hash = nsec3_hash(&closest, 0, &salt);
    let n_hash = nsec3_hash(&next_name, 0, &salt);
    let mut e_next = e_hash.clone();
    e_next[0] = e_next[0].wrapping_add(1);
    let place = |record: crate::ResourceRecord| {
        let label = record.name.labels().next().unwrap().to_vec();
        let mut labels = vec![label];
        labels.extend(party.zone.labels().map(<[u8]>::to_vec));
        crate::ResourceRecord {
            name: crate::Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap(),
            ..record
        }
    };
    // Zone-like encloser bitmap (NS+SOA) so §8.3 admits it as an encloser.
    let exact_e = place(nsec3_record(&e_hash, 0, 0, &salt, &e_next, &[2, 6, 46, 50]));
    let (n_owner, n_next) = covering_interval(&n_hash);
    let cover_n = place(nsec3_record(&n_owner, 0, 0, &salt, &n_next, &[46, 50]));
    let (e_rr, e_sig) = signed_proof(&party, &exact_e.name.clone(), vec![exact_e]);
    let (n_rr, n_sig) = signed_proof(&party, &cover_n.name.clone(), vec![cover_n]);
    let dummy = effect_dummy(&party, &salt);
    let proof = NegativeProof::Nsec3Nxdomain {
        closest_encloser: &closest,
        encloser: Nsec3Proof {
            chain: &[],
            rrset: &e_rr,
            signatures: &e_sig,
        },
        next_closer: Nsec3Proof {
            chain: &[],
            rrset: &n_rr,
            signatures: &n_sig,
        },
        wildcard: SignedProof {
            chain: &[],
            rrset: &dummy.0,
            signatures: &dummy.1,
        },
    };
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        Some(&proof),
        false,
    );
    assert_eq!(
        result.state,
        ValidationState::Secure,
        "reason={:?}",
        result.reason
    );
}

/// A valid signed NSEC3 record set used only to fill the unused wildcard slot.
fn effect_dummy(
    party: &Party,
    salt: &[u8],
) -> (Vec<crate::ResourceRecord>, Vec<crate::ResourceRecord>) {
    use super::fixture::{nsec3_hash, nsec3_record, signed_proof};
    let hash = nsec3_hash(&name("zz.example"), 0, salt);
    let mut next = hash.clone();
    next[0] = next[0].wrapping_add(1);
    let mut record = nsec3_record(&hash, 0, 0, salt, &next, &[46, 50]);
    let label = record.name.labels().next().unwrap().to_vec();
    let mut labels = vec![label];
    labels.extend(party.zone.labels().map(<[u8]>::to_vec));
    record.name = crate::Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap();
    signed_proof(party, &record.name.clone(), vec![record])
}

fn dname_rdata(target: &crate::Name) -> Vec<u8> {
    let mut data = Vec::new();
    crate::message::encode_name(target, &mut data).unwrap();
    data
}

#[test]
fn dna_malformed_target_is_bogus() {
    let party = Party::new(21, "example");
    let q = question("a.b.example", RecordType::A);
    let owner = name("b.example");
    let mut dname = ResourceRecord {
        name: owner.clone(),
        rtype: RecordType::Other(39),
        class: Class::In,
        ttl: 60,
        rdata: RData::Unknown {
            rtype: 39,
            data: dname_rdata(&name("c.example")),
        },
    };
    let sig = party.sign(&owner, 39, std::slice::from_ref(&dname));
    // Corrupt the DNAME RDATA with a compression pointer after signing; the
    // strict decoder rejects it before substitution.
    dname.rdata = RData::Unknown {
        rtype: 39,
        data: vec![0xc0, 0x0c],
    };
    let response = message(&q, vec![dname, sig], Vec::new(), Rcode::NoError);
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
}

#[test]
fn dna_synthesis_followed_by_final_answer_is_secure() {
    let party = Party::new(22, "example");
    let q = question("a.b.example", RecordType::A);
    let dname = ResourceRecord {
        name: name("b.example"),
        rtype: RecordType::Other(39),
        class: Class::In,
        ttl: 60,
        rdata: RData::Unknown {
            rtype: 39,
            data: dname_rdata(&name("c.example")),
        },
    };
    let dname_sig = party.sign(&name("b.example"), 39, std::slice::from_ref(&dname));
    let synthesized = name("a.c.example");
    let a = a_record(&synthesized, 60);
    let a_sig = party.sign(&synthesized, 1, std::slice::from_ref(&a));
    let response = message(
        &q,
        vec![dname, dname_sig, a, a_sig],
        Vec::new(),
        Rcode::NoError,
    );
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Secure);
    let _ = rdata(&response.answers[0]);
}

#[test]
fn direct_anchor_without_dnskey_rrset_verifies() {
    let party = Party::new(23, "example");
    let q = question("www.example", RecordType::A);
    let a = a_record(&q.name, 60);
    let sig = party.sign(&q.name, 1, std::slice::from_ref(&a));
    let response = message(&q, vec![a, sig], Vec::new(), Rcode::NoError);
    let key = party.key();
    let result = run(
        &response,
        &q,
        &evidence(&party, &key),
        &party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Secure);
}
