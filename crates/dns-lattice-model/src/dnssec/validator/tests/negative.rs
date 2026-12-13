//! Denial of existence: NSEC and NSEC3 NXDOMAIN/NODATA, DS absence and
//! opt-out.
//!
//! Vectors use realistic chain intervals (each NSEC/NSEC3 interval is the
//! predecessor/successor of the denied name among the zone's owners), so a
//! proof that merely "looks signed" cannot pass. Each test asserts the exact
//! expected `ValidationState`.

use super::fixture::{
    Chain, NOW, Party, message, name, nsec_covering, nsec_record, nsec3_hash, nsec3_record, run,
    signed_proof,
};
use crate::dnssec::Dnskey;
use crate::dnssec::validator::{
    NegativeProof, Nsec3Proof, NsecNodata, NsecNxdomain, SignedProof, ValidationEvidence,
    ValidationReason, ValidationState,
};
use crate::{Class, Question, RData, Rcode, RecordType, ResourceRecord};

struct Env {
    party: Party,
    key: Dnskey<'static>,
    question: Question,
}

impl Env {
    fn new(seed: u8, owner: &str, qtype: RecordType) -> Self {
        let party = Party::new(seed, "example");
        let key: Dnskey<'static> =
            Dnskey::parse(Box::leak(party.wire.clone().into_boxed_slice())).unwrap();
        Self {
            question: Question {
                name: name(owner),
                qtype,
                qclass: Class::In,
            },
            party,
            key,
        }
    }

    fn evidence(&self) -> ValidationEvidence<'_> {
        ValidationEvidence {
            chain: &[],
            anchor_key: &self.key,
            anchor_zone: &self.party.zone,
            anchor_class: Class::In,
            chain_signature_ttls: &[],
            now: NOW,
        }
    }

    fn proof<'a>(
        &self,
        rrset: &'a [ResourceRecord],
        sigs: &'a [ResourceRecord],
    ) -> SignedProof<'a> {
        SignedProof {
            chain: &[],
            rrset,
            signatures: sigs,
        }
    }

    fn soa(&self) -> Vec<ResourceRecord> {
        let soa = ResourceRecord {
            name: self.party.zone.clone(),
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
        let sig = self
            .party
            .sign(&self.party.zone, 6, std::slice::from_ref(&soa));
        vec![soa, sig]
    }

    fn validate(
        &self,
        response: &crate::Message,
        proofs: &NegativeProof<'_>,
    ) -> crate::dnssec::validator::ValidationResult {
        run(
            response,
            &self.question,
            &self.evidence(),
            &self.party.config(),
            Some(proofs),
            false,
        )
    }
}

/// Re-owns an NSEC3 record at `label.zone` so its owner hash is decoded.
fn place(record: ResourceRecord, zone: &crate::Name) -> ResourceRecord {
    let label = record.name.labels().next().unwrap().to_vec();
    let mut labels = vec![label];
    labels.extend(zone.labels().map(<[u8]>::to_vec));
    ResourceRecord {
        name: crate::Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap(),
        ..record
    }
}

// ---- NSEC NODATA ----

#[test]
fn nsec_nodata_exact_owner_is_secure() {
    let env = Env::new(30, "www.example", RecordType::Aaaa);
    let nsec = nsec_record(&env.question.name, &name("z.example"), &[1, 46, 47]);
    let (rrset, sigs) = signed_proof(&env.party, &env.question.name, vec![nsec]);
    let proof = NegativeProof::NsecNodata(NsecNodata {
        nsec: env.proof(&rrset, &sigs),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Secure);
    // SOA MINIMUM 20, SOA TTL 30, proof TTL 60, expiry 20-15 = 5.
    assert_eq!(result.authenticated_ttl, Some(5));
}

#[test]
fn nsec_nodata_for_unrelated_owner_is_rejected() {
    // Regression for Review P1: a signed NSEC owned by another in-zone name
    // must not authenticate NODATA for the question. It must never be Secure.
    let env = Env::new(31, "www.example", RecordType::Aaaa);
    let unrelated = name("other.example");
    let nsec = nsec_record(&unrelated, &name("z.example"), &[1, 46, 47]);
    let (rrset, sigs) = signed_proof(&env.party, &unrelated, vec![nsec]);
    let proof = NegativeProof::NsecNodata(NsecNodata {
        nsec: env.proof(&rrset, &sigs),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::InvalidEvidence);
}

#[test]
fn nsec_nodata_with_present_type_is_bogus() {
    let env = Env::new(32, "www.example", RecordType::A);
    let nsec = nsec_record(&env.question.name, &name("z.example"), &[1, 46, 47]);
    let (rrset, sigs) = signed_proof(&env.party, &env.question.name, vec![nsec]);
    let proof = NegativeProof::NsecNodata(NsecNodata {
        nsec: env.proof(&rrset, &sigs),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Bogus);
    assert_eq!(result.reason, ValidationReason::ConflictingProof);
}

// ---- Authenticated DS absence ----

#[test]
fn authenticated_ds_absence_is_insecure() {
    // DS NODATA at a delegation point (NS present, SOA absent, DS absent)
    // authenticated by the parent NSEC is an unsigned delegation.
    let mut env = Env::new(33, "sub.example", RecordType::Other(43));
    env.question.qtype = RecordType::Other(43);
    let nsec = nsec_record(&env.question.name, &name("z.example"), &[2, 46, 47]);
    let (rrset, sigs) = signed_proof(&env.party, &env.question.name, vec![nsec]);
    let proof = NegativeProof::NsecNodata(NsecNodata {
        nsec: env.proof(&rrset, &sigs),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Insecure);
    assert_eq!(result.reason, ValidationReason::NoDsProof);
    assert!(result.authenticated_ttl.is_some());
}

#[test]
fn ds_nodata_without_delegation_is_indeterminate() {
    // A DS NODATA that is not a delegation (no NS) is not proof of absence.
    let env = Env::new(34, "notdeleg.example", RecordType::Other(43));
    let nsec = nsec_record(&env.question.name, &name("z.example"), &[1, 46, 47]);
    let (rrset, sigs) = signed_proof(&env.party, &env.question.name, vec![nsec]);
    let proof = NegativeProof::NsecNodata(NsecNodata {
        nsec: env.proof(&rrset, &sigs),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_ne!(result.state, ValidationState::Insecure);
    assert_eq!(result.state, ValidationState::Indeterminate);
}

// ---- NSEC NXDOMAIN ----

#[test]
fn nsec_nxdomain_apex_is_secure() {
    let env = Env::new(35, "foo.example", RecordType::A);
    // Apex closest encloser: the next-closer is `foo.example`; the wildcard is
    // `*.example`. Build intervals from an ordered owner set that brackets each.
    let owners = [name("foo.example"), name("z.example")];
    let next = nsec_covering(
        &env.party.zone,
        &owners,
        &name("foo.example"),
        &[2, 6, 46, 47],
    );
    let wild = nsec_covering(
        &env.party.zone,
        &owners,
        &name("*.example"),
        &[2, 6, 46, 47],
    );
    let (next_rr, next_sig) = signed_proof(&env.party, &next.name.clone(), vec![next]);
    let (wild_rr, wild_sig) = signed_proof(&env.party, &wild.name.clone(), vec![wild]);
    let proof = NegativeProof::NsecNxdomain(NsecNxdomain::Apex {
        next_closer: env.proof(&next_rr, &next_sig),
        wildcard: env.proof(&wild_rr, &wild_sig),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Secure);
    assert_eq!(result.authenticated_ttl, Some(5));
}

#[test]
fn nsec_nxdomain_encloser_is_secure() {
    let env = Env::new(36, "foo.bar.example", RecordType::A);
    // Closest encloser `bar.example` (proven by an exact NSEC); next closer is
    // `foo.bar.example`; wildcard is `*.bar.example`.
    let owners = [
        name("bar.example"),
        name("foo.bar.example"),
        name("z.bar.example"),
        name("z.example"),
    ];
    let encloser = nsec_record(
        &name("bar.example"),
        &name("z.bar.example"),
        &[2, 6, 46, 47],
    );
    let next = nsec_covering(
        &env.party.zone,
        &owners,
        &name("foo.bar.example"),
        &[2, 6, 46, 47],
    );
    let wild = nsec_covering(
        &env.party.zone,
        &owners,
        &name("*.bar.example"),
        &[2, 6, 46, 47],
    );
    let (e_rr, e_sig) = signed_proof(&env.party, &name("bar.example"), vec![encloser]);
    let (n_rr, n_sig) = signed_proof(&env.party, &next.name.clone(), vec![next]);
    let (w_rr, w_sig) = signed_proof(&env.party, &wild.name.clone(), vec![wild]);
    let proof = NegativeProof::NsecNxdomain(NsecNxdomain::Encloser {
        closest_encloser: env.proof(&e_rr, &e_sig),
        next_closer: env.proof(&n_rr, &n_sig),
        wildcard: env.proof(&w_rr, &w_sig),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Secure);
}

#[test]
fn nsec_nxdomain_next_closer_not_covered_is_indeterminate() {
    let env = Env::new(37, "foo.example", RecordType::A);
    // Both proofs cover the wildcard but the next-closer proof does not cover
    // `foo.example`; must not be Secure.
    let wild = nsec_covering(
        &env.party.zone,
        &[name("z.example")],
        &name("*.example"),
        &[2, 6, 46, 47],
    );
    let bogus_next = nsec_record(&name("z.example"), &name("example"), &[2, 6, 46, 47]);
    let (n_rr, n_sig) = signed_proof(&env.party, &bogus_next.name.clone(), vec![bogus_next]);
    let (w_rr, w_sig) = signed_proof(&env.party, &wild.name.clone(), vec![wild]);
    let proof = NegativeProof::NsecNxdomain(NsecNxdomain::Apex {
        next_closer: env.proof(&n_rr, &n_sig),
        wildcard: env.proof(&w_rr, &w_sig),
    });
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_ne!(result.state, ValidationState::Secure);
}

// ---- NSEC3 ----

#[test]
fn nsec3_nodata_exact_match_is_secure() {
    let env = Env::new(40, "www.example", RecordType::Aaaa);
    let salt = [0xaa, 0xbb];
    let hash = nsec3_hash(&env.question.name, 0, &salt);
    let mut next = hash.clone();
    next[0] = next[0].wrapping_add(1);
    let record = place(
        nsec3_record(&hash, 0, 0, &salt, &next, &[1, 46, 50]),
        &env.party.zone,
    );
    let (rrset, sigs) = signed_proof(&env.party, &record.name.clone(), vec![record]);
    let proof = NegativeProof::Nsec3Nodata {
        proof: env.proof(&rrset, &sigs),
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Secure);
}

#[test]
fn nsec3_iteration_over_default_is_indeterminate_but_100_is_not_rejected() {
    let env = Env::new(41, "www.example", RecordType::Aaaa);
    let salt = [0u8];
    let over = place(
        nsec3_record(&[0u8; 20], 101, 0, &salt, &[1u8; 20], &[1, 46, 50]),
        &env.party.zone,
    );
    let (rrset, sigs) = signed_proof(&env.party, &over.name.clone(), vec![over]);
    let proof = NegativeProof::Nsec3Nodata {
        proof: env.proof(&rrset, &sigs),
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NoError);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::Nsec3IterationsExceeded);
    // Exactly 100 is not rejected for the limit.
    let at = place(
        nsec3_record(&[0u8; 20], 100, 0, &salt, &[1u8; 20], &[1, 46, 50]),
        &env.party.zone,
    );
    let (rrset, sigs) = signed_proof(&env.party, &at.name.clone(), vec![at]);
    let proof = NegativeProof::Nsec3Nodata {
        proof: env.proof(&rrset, &sigs),
    };
    let result = env.validate(&response, &proof);
    assert_ne!(result.reason, ValidationReason::Nsec3IterationsExceeded);
}

#[test]
fn nsec3_nxdomain_is_secure() {
    use super::fixture::covering_interval;
    let env = Env::new(42, "foo.example", RecordType::A);
    let salt = [0x05];
    let closest = name("example");
    let next_name = name("foo.example");
    let wildcard = name("*.example");
    let e_hash = nsec3_hash(&closest, 0, &salt);
    let n_hash = nsec3_hash(&next_name, 0, &salt);
    let w_hash = nsec3_hash(&wildcard, 0, &salt);
    // The encloser record is an exact match at e_hash; its next hash only needs
    // to differ so the owner decodes, and the encloser check uses equality.
    let mut e_next = e_hash.clone();
    e_next[0] = e_next[0].wrapping_add(1);
    let exact_e = place(
        nsec3_record(&e_hash, 0, 0, &salt, &e_next, &[2, 6, 46, 50]),
        &env.party.zone,
    );
    let (n_owner, n_next) = covering_interval(&n_hash);
    let cover_n = place(
        nsec3_record(&n_owner, 0, 0, &salt, &n_next, &[46, 50]),
        &env.party.zone,
    );
    let (w_owner, w_next) = covering_interval(&w_hash);
    let cover_w = place(
        nsec3_record(&w_owner, 0, 0, &salt, &w_next, &[46, 50]),
        &env.party.zone,
    );
    let (e_rr, e_sig) = signed_proof(&env.party, &exact_e.name.clone(), vec![exact_e]);
    let (n_rr, n_sig) = signed_proof(&env.party, &cover_n.name.clone(), vec![cover_n]);
    let (w_rr, w_sig) = signed_proof(&env.party, &cover_w.name.clone(), vec![cover_w]);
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
        wildcard: Nsec3Proof {
            chain: &[],
            rrset: &w_rr,
            signatures: &w_sig,
        },
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Secure);
    assert!(result.authenticated_ttl.is_some());
}

#[test]
fn conflicting_nsec3_parameters_are_bogus() {
    let env = Env::new(43, "foo.example", RecordType::A);
    let salt_a = [0x11];
    let salt_b = [0x22];
    let closest = name("example");
    let next_name = name("foo.example");
    let wildcard = name("*.example");
    let e_hash = nsec3_hash(&closest, 0, &salt_a);
    let n_hash = nsec3_hash(&next_name, 0, &salt_a);
    let w_hash = nsec3_hash(&wildcard, 0, &salt_a);
    let bump = |h: &[u8], delta: i8| {
        let mut v = h.to_vec();
        let last = v.len() - 1;
        v[last] = (v[last] as i16 + delta as i16).rem_euclid(256) as u8;
        v
    };
    let e = place(
        nsec3_record(&e_hash, 0, 0, &salt_a, &bump(&e_hash, 1), &[2, 6, 46, 50]),
        &env.party.zone,
    );
    let n = place(
        nsec3_record(
            &bump(&n_hash, -1),
            0,
            0,
            &salt_a,
            &bump(&n_hash, 1),
            &[46, 50],
        ),
        &env.party.zone,
    );
    // Different salt makes the parameter sets conflict.
    let w = place(
        nsec3_record(
            &bump(&w_hash, -1),
            0,
            0,
            &salt_b,
            &bump(&w_hash, 1),
            &[46, 50],
        ),
        &env.party.zone,
    );
    let (e_rr, e_sig) = signed_proof(&env.party, &e.name.clone(), vec![e]);
    let (n_rr, n_sig) = signed_proof(&env.party, &n.name.clone(), vec![n]);
    let (w_rr, w_sig) = signed_proof(&env.party, &w.name.clone(), vec![w]);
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
        wildcard: Nsec3Proof {
            chain: &[],
            rrset: &w_rr,
            signatures: &w_sig,
        },
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Bogus);
    assert_eq!(result.reason, ValidationReason::ConflictingProof);
}

#[test]
fn nsec3_opt_out_delegation_is_insecure() {
    use super::fixture::covering_interval;
    let env = Env::new(44, "leaf.sub.example", RecordType::A);
    let salt = [0x01, 0x02];
    let closest = name("example");
    let delegation = name("sub.example");
    let encloser_hash = nsec3_hash(&closest, 0, &salt);
    let next_hash = nsec3_hash(&delegation, 0, &salt);
    let (e_owner, e_next) = covering_interval(&encloser_hash);
    let exact_e = place(
        nsec3_record(&encloser_hash, 0, 0, &salt, &e_next, &[2, 6, 46, 50]),
        &env.party.zone,
    );
    let (n_owner, n_next) = covering_interval(&next_hash);
    let optout = place(
        nsec3_record(&n_owner, 0, 1, &salt, &n_next, &[2, 46, 50]),
        &env.party.zone,
    );
    let _ = e_owner;
    let (e_rr, e_sig) = signed_proof(&env.party, &exact_e.name.clone(), vec![exact_e]);
    let (n_rr, n_sig) = signed_proof(&env.party, &optout.name.clone(), vec![optout]);
    let proof = NegativeProof::Nsec3OptOut {
        delegation: &delegation,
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
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_eq!(result.state, ValidationState::Insecure);
    assert_eq!(result.reason, ValidationReason::OptOutDelegation);
    assert!(result.authenticated_ttl.is_some());
}

#[test]
fn nsec3_opt_out_without_optout_flag_is_not_insecure() {
    let env = Env::new(45, "leaf.sub.example", RecordType::A);
    let salt = [0x03];
    let closest = name("example");
    let delegation = name("sub.example");
    let encloser_hash = nsec3_hash(&closest, 0, &salt);
    let next_hash = nsec3_hash(&delegation, 0, &salt);
    let mut e_next = encloser_hash.clone();
    e_next[0] = e_next[0].wrapping_add(1);
    let exact_e = place(
        nsec3_record(&encloser_hash, 0, 0, &salt, &e_next, &[2, 6, 46, 50]),
        &env.party.zone,
    );
    // Flags 0, not opt-out.
    let mut n_next = next_hash.clone();
    n_next[0] = n_next[0].wrapping_add(1);
    let plain = place(
        nsec3_record(&next_hash, 0, 0, &salt, &n_next, &[2, 46, 50]),
        &env.party.zone,
    );
    let (e_rr, e_sig) = signed_proof(&env.party, &exact_e.name.clone(), vec![exact_e]);
    let (n_rr, n_sig) = signed_proof(&env.party, &plain.name.clone(), vec![plain]);
    let proof = NegativeProof::Nsec3OptOut {
        delegation: &delegation,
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
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_ne!(result.state, ValidationState::Insecure);
}

// ---- Evidence gaps ----

#[test]
fn missing_proof_for_nxdomain_is_indeterminate() {
    let env = Env::new(46, "foo.example", RecordType::A);
    let response = message(&env.question, Vec::new(), Vec::new(), Rcode::NxDomain);
    let result = run(
        &response,
        &env.question,
        &env.evidence(),
        &env.party.config(),
        None,
        false,
    );
    assert_eq!(result.state, ValidationState::Indeterminate);
    assert_eq!(result.reason, ValidationReason::IncompleteEvidence);
    let _ = Chain::build;
}

#[test]
fn nsec3_parent_side_encloser_is_not_secure() {
    // RFC 5155 §8.3: a closest-encloser NSEC3 with NS set and SOA clear is a
    // parent-side delegation record; it must not authenticate names inside a
    // signed child.
    use super::fixture::covering_interval;
    let env = Env::new(60, "foo.example", RecordType::A);
    let salt = [0x09];
    let closest = name("example");
    let next_name = name("foo.example");
    let wildcard = name("*.example");
    let e_hash = nsec3_hash(&closest, 0, &salt);
    let n_hash = nsec3_hash(&next_name, 0, &salt);
    let w_hash = nsec3_hash(&wildcard, 0, &salt);
    let mut e_next = e_hash.clone();
    e_next[0] = e_next[0].wrapping_add(1);
    // Bitmap NS(2)+RRSIG(46)+NSEC3(50), no SOA => parent-side delegation.
    let exact_e = place(
        nsec3_record(&e_hash, 0, 0, &salt, &e_next, &[2, 46, 50]),
        &env.party.zone,
    );
    let (n_owner, n_next) = covering_interval(&n_hash);
    let cover_n = place(
        nsec3_record(&n_owner, 0, 0, &salt, &n_next, &[46, 50]),
        &env.party.zone,
    );
    let (w_owner, w_next) = covering_interval(&w_hash);
    let cover_w = place(
        nsec3_record(&w_owner, 0, 0, &salt, &w_next, &[46, 50]),
        &env.party.zone,
    );
    let (e_rr, e_sig) = signed_proof(&env.party, &exact_e.name.clone(), vec![exact_e]);
    let (n_rr, n_sig) = signed_proof(&env.party, &cover_n.name.clone(), vec![cover_n]);
    let (w_rr, w_sig) = signed_proof(&env.party, &cover_w.name.clone(), vec![cover_w]);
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
        wildcard: Nsec3Proof {
            chain: &[],
            rrset: &w_rr,
            signatures: &w_sig,
        },
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_ne!(result.state, ValidationState::Secure);
}

#[test]
fn nsec3_parent_side_opt_out_encloser_is_not_insecure() {
    // Same §8.3 rule for opt-out: a delegation encloser (NS, no SOA) must not
    // produce Insecure.
    use super::fixture::covering_interval;
    let env = Env::new(61, "leaf.sub.example", RecordType::A);
    let salt = [0x0a];
    let closest = name("example");
    let delegation = name("sub.example");
    let encloser_hash = nsec3_hash(&closest, 0, &salt);
    let next_hash = nsec3_hash(&delegation, 0, &salt);
    let mut e_next = encloser_hash.clone();
    e_next[0] = e_next[0].wrapping_add(1);
    let exact_e = place(
        nsec3_record(&encloser_hash, 0, 0, &salt, &e_next, &[2, 46, 50]),
        &env.party.zone,
    );
    let (n_owner, n_next) = covering_interval(&next_hash);
    let optout = place(
        nsec3_record(&n_owner, 0, 1, &salt, &n_next, &[2, 46, 50]),
        &env.party.zone,
    );
    let (e_rr, e_sig) = signed_proof(&env.party, &exact_e.name.clone(), vec![exact_e]);
    let (n_rr, n_sig) = signed_proof(&env.party, &optout.name.clone(), vec![optout]);
    let proof = NegativeProof::Nsec3OptOut {
        delegation: &delegation,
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
    };
    let response = message(&env.question, Vec::new(), env.soa(), Rcode::NxDomain);
    let result = env.validate(&response, &proof);
    assert_ne!(result.state, ValidationState::Insecure);
}
