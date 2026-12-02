//! Fixed structural caps applied by the offline validator.

/// Maximum RRSIG records accepted for one RRset.
pub const MAX_RRSIGS_PER_RRSET: usize = 8;

/// Maximum DNSKEY candidates sharing an RRSIG's algorithm and key tag that
/// are tried against one signature.
pub const MAX_KEY_CANDIDATES: usize = 2;

/// Maximum zones in one supplied positive chain, excluding the anchor.
pub const MAX_CHAIN_ZONES: usize = 32;

/// Maximum CNAME/DNAME aliases followed in one answer.
pub const MAX_ALIASES: usize = 64;
