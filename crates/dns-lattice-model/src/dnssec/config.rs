//! DNSSEC validation configuration and supported-algorithm policy.
//!
//! This module defines the opt-in `dnssec-validation` feature's configuration
//! values and the algorithm/digest policy a validator applies. It does not
//! perform validation: chain discovery, answer proofs, resolver flags and
//! cache integration are separate. Treat the values here as the contract the
//! future validator and resolver will share.

use crate::dnssec::anchors::TrustAnchorSet;

/// Default effective NSEC3 additional-iteration limit (RFC 5155 §10.3
/// conservative recommendation).
pub const DEFAULT_NSEC3_ITERATIONS: u16 = 100;
/// Default maximum DNSSEC records processed during one validation.
pub const DEFAULT_MAX_DNSSEC_RECORDS: usize = 512;
/// Default maximum canonical DNSSEC bytes processed during one validation
/// (1 MiB).
pub const DEFAULT_MAX_DNSSEC_BYTES: usize = 1 << 20;
/// Default maximum work units (signature verifications, DNSKEY candidate
/// trials and NSEC3 digest invocations) for one validation.
pub const DEFAULT_MAX_WORK_UNITS: usize = 4096;

/// A DNSSEC signature algorithm this crate can validate.
///
/// The set is fixed to the algorithms verified by the bundled ring backend.
/// DS digest types are handled separately by [`DsDigestType`]. When
/// `dnssec-validation` is enabled its defaults are all of these; with only
/// `dnssec-ring` enabled the same algorithms are available through
/// [`crate::dnssec::crypto::RingVerifier`] without any validation policy.
///
/// Algorithms 5 and 7 are legacy RSA/SHA-1 verifiers retained for zone
/// interoperability (RFC 9904 keeps them MUST-implement for validation).
/// They are validation-only: this crate does not sign, and their use as
/// signing algorithms is not authorized by this type. Algorithms 1, 3, 6, 12
/// and 16 are not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DnssecAlgorithm {
    /// RSA/SHA-1, algorithm 5 (RFC 4034). Verification only; legacy.
    RsaSha1 = 5,
    /// RSA/SHA-1/NSEC3, algorithm 7 (RFC 5155 §2). Verification only; legacy.
    RsaSha1Nsec3Sha1 = 7,
    /// RSA/SHA-256, algorithm 8 (RFC 5702).
    RsaSha256 = 8,
    /// RSA/SHA-512, algorithm 10 (RFC 5702).
    RsaSha512 = 10,
    /// ECDSA P-256/SHA-256, algorithm 13 (RFC 6605), fixed-width `r||s`.
    EcdsaP256Sha256 = 13,
    /// ECDSA P-384/SHA-384, algorithm 14 (RFC 6605), fixed-width `r||s`.
    EcdsaP384Sha384 = 14,
    /// Ed25519, algorithm 15 (RFC 8080).
    Ed25519 = 15,
}

impl DnssecAlgorithm {
    /// Every supported algorithm, in ascending number order.
    pub const ALL: [Self; 7] = [
        Self::RsaSha1,
        Self::RsaSha1Nsec3Sha1,
        Self::RsaSha256,
        Self::RsaSha512,
        Self::EcdsaP256Sha256,
        Self::EcdsaP384Sha384,
        Self::Ed25519,
    ];

    /// The numeric DNSSEC algorithm code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// True for the verification-only legacy RSA/SHA-1 algorithms 5 and 7.
    /// These are accepted for validating existing zones, never for signing.
    pub const fn is_legacy_verification_only(self) -> bool {
        matches!(self, Self::RsaSha1 | Self::RsaSha1Nsec3Sha1)
    }

    /// Maps a numeric algorithm code, returning `None` for unsupported
    /// algorithms such as RSAMD5 (1), DSA (3, 6), GOST (12), Ed448 (16), or
    /// private/unknown codes.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            5 => Some(Self::RsaSha1),
            7 => Some(Self::RsaSha1Nsec3Sha1),
            8 => Some(Self::RsaSha256),
            10 => Some(Self::RsaSha512),
            13 => Some(Self::EcdsaP256Sha256),
            14 => Some(Self::EcdsaP384Sha384),
            15 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// A DS digest type this crate can compute for verification.
///
/// Digest type 1 (SHA-1) is legacy and kept for interoperability: RFC 9904
/// keeps it MUST-implement for validation while forbidding its use to create
/// new DS records. This crate does not generate DS records, so SHA-1 is used
/// only to compare against a received DS during validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DsDigestType {
    /// SHA-1, digest type 1 (RFC 4034). Verification only; MUST NOT be used
    /// to generate new DS records.
    Sha1 = 1,
    /// SHA-256, digest type 2 (RFC 4509).
    Sha256 = 2,
    /// SHA-384, digest type 4 (RFC 6605).
    Sha384 = 4,
}

impl DsDigestType {
    /// Every supported digest type, in ascending number order.
    pub const ALL: [Self; 3] = [Self::Sha1, Self::Sha256, Self::Sha384];

    /// True for the legacy verification-only SHA-1 digest type 1. Used to
    /// compare received DS records, never to generate new DS.
    pub const fn is_legacy_verification_only(self) -> bool {
        matches!(self, Self::Sha1)
    }

    /// The numeric DS digest type code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Maps a numeric digest type, returning `None` for GOST (3) and
    /// private, unassigned, or otherwise unsupported codes.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Sha1),
            2 => Some(Self::Sha256),
            4 => Some(Self::Sha384),
            _ => None,
        }
    }
}

/// Immutable DNSSEC validation configuration.
///
/// A configuration always carries a validated, non-empty anchor set. The
/// supported algorithm and digest lists are advisory: they record what an
/// operator accepts. A validator that meets data using an algorithm or digest
/// outside the lists must classify the result as indeterminate rather than
/// insecure, exactly as it does for any unsupported algorithm.
///
/// The whole value is `Send + Sync` and cheaply cloneable; once validation is
/// wired into the resolver the configuration is frozen at build time, so
/// changing anchors means constructing a new configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnssecConfig {
    /// Trust anchors used to start every chain. Never empty.
    pub anchors: TrustAnchorSet,
    /// Signature algorithms accepted as secure.
    pub algorithms: Vec<DnssecAlgorithm>,
    /// DS digest types accepted as secure.
    pub digest_types: Vec<DsDigestType>,
    /// Effective NSEC3 iteration limit (default [`DEFAULT_NSEC3_ITERATIONS`]).
    ///
    /// A supplied NSEC3 record whose iteration count exceeds this value is
    /// rejected before hashing and classified as indeterminate, never
    /// insecure. The only upper bound is the 16-bit wire field (65535); a
    /// configured `0` accepts only zero-iteration records. There is no fixed
    /// application ceiling.
    pub nsec3_iterations: u16,
    /// Maximum number of DNSSEC records processed per validation.
    pub max_records: usize,
    /// Maximum aggregate canonical DNSSEC bytes processed per validation.
    pub max_bytes: usize,
    /// Maximum work units per validation.
    pub max_work_units: usize,
}

impl DnssecConfig {
    /// Builds a configuration from a trust-anchor set.
    ///
    /// Accepts every supported algorithm and digest type by default.
    /// Construct the `anchors` from [`TrustAnchorSet::root`] to use the
    /// bundled root anchors.
    #[must_use]
    pub fn new(anchors: TrustAnchorSet) -> Self {
        Self {
            anchors,
            algorithms: DnssecAlgorithm::ALL.to_vec(),
            digest_types: DsDigestType::ALL.to_vec(),
            nsec3_iterations: DEFAULT_NSEC3_ITERATIONS,
            max_records: DEFAULT_MAX_DNSSEC_RECORDS,
            max_bytes: DEFAULT_MAX_DNSSEC_BYTES,
            max_work_units: DEFAULT_MAX_WORK_UNITS,
        }
    }

    /// Sets the effective NSEC3 iteration limit.
    ///
    /// Any `u16` is representable and accepted; there is no fixed ceiling.
    /// Records above the configured value become indeterminate before
    /// hashing. See [`Self::nsec3_iterations`].
    #[must_use]
    pub fn with_nsec3_iterations(mut self, iterations: u16) -> Self {
        self.nsec3_iterations = iterations;
        self
    }

    /// Sets the per-validation DNSSEC record budget.
    ///
    /// `records` must be nonzero; a zero budget could never validate an
    /// answer and is rejected so the failure is a configuration error rather
    /// than a permanent indeterminate result.
    pub fn with_validation_record_budget(mut self, records: usize) -> Result<Self, ConfigError> {
        if records == 0 {
            return Err(ConfigError::ZeroBudget);
        }
        self.max_records = records;
        Ok(self)
    }

    /// Sets the per-validation canonical-byte budget (nonzero).
    pub fn with_validation_byte_budget(mut self, bytes: usize) -> Result<Self, ConfigError> {
        if bytes == 0 {
            return Err(ConfigError::ZeroBudget);
        }
        self.max_bytes = bytes;
        Ok(self)
    }

    /// Sets the per-validation work-unit budget (nonzero).
    pub fn with_validation_work_budget(mut self, units: usize) -> Result<Self, ConfigError> {
        if units == 0 {
            return Err(ConfigError::ZeroBudget);
        }
        self.max_work_units = units;
        Ok(self)
    }

    /// Replaces the accepted signature algorithms.
    ///
    /// Duplicates are collapsed and the list is sorted by algorithm number.
    /// An empty list is rejected: a validator with no acceptable signature
    /// algorithm could never mark any answer secure. Removing an algorithm
    /// does not make its use insecure; the validator reports it as
    /// indeterminate.
    pub fn with_algorithms(
        mut self,
        algorithms: impl IntoIterator<Item = DnssecAlgorithm>,
    ) -> Result<Self, ConfigError> {
        let mut accepted: Vec<DnssecAlgorithm> = Vec::new();
        for algorithm in algorithms {
            if !accepted.contains(&algorithm) {
                accepted.push(algorithm);
            }
        }
        accepted.sort_unstable();
        if accepted.is_empty() {
            return Err(ConfigError::NoAlgorithms);
        }
        self.algorithms = accepted;
        Ok(self)
    }

    /// Replaces the accepted DS digest types.
    ///
    /// Duplicates are collapsed and the list is sorted by digest type. An
    /// empty list is rejected, for the same reason as
    /// [`Self::with_algorithms`].
    pub fn with_digest_types(
        mut self,
        digest_types: impl IntoIterator<Item = DsDigestType>,
    ) -> Result<Self, ConfigError> {
        let mut accepted: Vec<DsDigestType> = Vec::new();
        for digest_type in digest_types {
            if !accepted.contains(&digest_type) {
                accepted.push(digest_type);
            }
        }
        accepted.sort_unstable();
        if accepted.is_empty() {
            return Err(ConfigError::NoDigestTypes);
        }
        self.digest_types = accepted;
        Ok(self)
    }

    /// True if `algorithm` is accepted as secure by this configuration.
    #[must_use]
    pub fn accepts_algorithm(&self, algorithm: DnssecAlgorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }

    /// True if `digest_type` is accepted as secure by this configuration.
    #[must_use]
    pub fn accepts_digest(&self, digest_type: DsDigestType) -> bool {
        self.digest_types.contains(&digest_type)
    }
}

/// Failure to build a DNSSEC validation configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// No signature algorithm remained after filtering.
    NoAlgorithms,
    /// No DS digest type remained after filtering.
    NoDigestTypes,
    /// A per-validation record, byte or work budget was set to zero.
    ZeroBudget,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC configuration error: {self:?}")
    }
}
impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests;
