//! DNSSEC RSA verification (RFC 3110 key format).
//!
//! Supports RSA/SHA-1 (algorithms 5 and 7), RSA/SHA-256 (8) and RSA/SHA-512
//! (10). Algorithms 5 and 7 are verification-only legacy algorithms:
//! RFC 9904 keeps them MUST-implement for validation because zones still
//! publish them, while their use for signing is NOT RECOMMENDED. This crate
//! never signs; algorithms 5 and 7 are accepted only through the same
//! `RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY` primitive. Algorithms 5 and
//! 7 share the identical RSA/SHA-1 signature scheme; the DNSSEC algorithm
//! number only signals whether the signer also understands NSEC3, so both
//! dispatch to one verifier while their identity is preserved by the caller
//! (key tag, RRSIG algorithm field, acceptance policy).

use super::CryptoError;

fn components(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let first = usize::from(*key.first()?);
    let (header, exponent_len) = if first == 0 {
        let len = usize::from(u16::from_be_bytes([*key.get(1)?, *key.get(2)?]));
        if len <= 255 {
            return None;
        }
        (3, len)
    } else {
        (1, first)
    };
    let end = header + exponent_len;
    let exponent = key.get(header..end)?;
    let modulus = key.get(end..)?;
    if exponent.first().copied().unwrap_or(0) == 0 || modulus.first().copied().unwrap_or(0) == 0 {
        return None;
    }
    Some((exponent, modulus))
}

pub(super) fn verify(
    algorithm: u8,
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let verifier = match algorithm {
        // Algorithms 5 (RSASHA1) and 7 (RSASHA1-NSEC3-SHA1) are the same
        // validation-only RSA/SHA-1 primitive (RFC 4034 / RFC 5155 §2).
        5 | 7 => &ring::signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        8 => &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        10 => &ring::signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        _ => return Err(CryptoError::UnsupportedAlgorithm),
    };
    let (exponent, modulus) = components(public_key).ok_or(CryptoError::InvalidSignature)?;
    ring::signature::RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    }
    .verify(verifier, data, signature)
    .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
#[allow(unused_imports)]
mod tests;
