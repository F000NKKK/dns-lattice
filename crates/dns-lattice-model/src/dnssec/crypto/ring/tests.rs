use super::{CryptoError, RingVerifier};
use crate::dnssec::crypto::SignatureVerifier;

#[test]
fn rejects_unsupported_and_malformed_keys() {
    assert_eq!(
        RingVerifier.verify(200, &[], &[], &[]),
        Err(CryptoError::UnsupportedAlgorithm)
    );
    for algorithm in [5, 7, 8, 10, 13, 14, 15] {
        assert_eq!(
            RingVerifier.verify(algorithm, &[], &[], &[]),
            Err(CryptoError::InvalidSignature)
        );
    }
}
