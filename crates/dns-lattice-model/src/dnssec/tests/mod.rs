//! Tests for the core DNSSEC record views, canonicalization and signature
//! helpers, split by responsibility so no source file exceeds the project's
//! 800-line limit.

use crate::dnssec::crypto::{CryptoError, DsDigest, SignatureVerifier};
use crate::{Class, Name, RData, ResourceRecord};

// Re-export the parent DNSSEC scope and the primitive imports above so the
// child test modules can keep the same `use super::*;` style the inline
// `mod tests` used.
#[cfg(all(feature = "dnssec-ring", feature = "dnssec-sha2"))]
pub(crate) use super::DnskeyAuthenticationError;
#[cfg(feature = "dnssec-ring")]
pub(crate) use super::SignatureError;
pub(crate) use super::{CanonicalError, Dnskey, Ds, Rrsig};
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-sha2"))]
pub(crate) use crate::dnssec::crypto;

mod records;
mod rrsig;
