use super::*;
use crate::dnssec::nsec3::Nsec3;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingHasher(AtomicUsize);
impl Nsec3Hasher for CountingHasher {
    fn algorithm(&self) -> u8 {
        1
    }
    fn digest(&self, input: &[u8], salt: &[u8]) -> Vec<u8> {
        self.0.fetch_add(1, Ordering::SeqCst);
        vec![input.len() as u8, salt.len() as u8]
    }
}

#[test]
fn enforces_algorithm_and_work_limit_before_hashing() {
    let hasher = CountingHasher(AtomicUsize::new(0));
    let name = Name::from_ascii("example").unwrap();
    let record = Nsec3::parse(&[1, 0, 0, 2, 0, 1, 42]).unwrap();
    assert_eq!(
        record.hash_name(&name, &hasher, 1),
        Err(Nsec3HashError::IterationLimit)
    );
    assert_eq!(hasher.0.load(Ordering::SeqCst), 0);
    assert!(record.hash_name(&name, &hasher, 2).is_ok());
    assert_eq!(hasher.0.load(Ordering::SeqCst), 3);
    let unknown = Nsec3::parse(&[2, 0, 0, 0, 0, 1, 42]).unwrap();
    assert_eq!(
        unknown.hash_name(&name, &hasher, 0),
        Err(Nsec3HashError::UnsupportedAlgorithm)
    );
    assert_eq!(hasher.0.load(Ordering::SeqCst), 3);
}

#[cfg(feature = "dnssec-ring")]
#[test]
fn matches_rfc_5155_example_and_is_case_insensitive() {
    let record = Nsec3::parse(&[1, 0, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 1, 42]).unwrap();
    let expected = [
        0x06, 0x53, 0x68, 0xab, 0xee, 0xd7, 0xec, 0x6e, 0x9f, 0xeb, 0xa9, 0x6b, 0x8c, 0x8b, 0xc3,
        0xe8, 0xb7, 0x91, 0xf7, 0x16,
    ];
    for name in ["example", "ExAmPlE."] {
        assert_eq!(
            record
                .hash_name(&Name::from_ascii(name).unwrap(), &RingSha1, 12)
                .unwrap(),
            expected
        );
    }
}
