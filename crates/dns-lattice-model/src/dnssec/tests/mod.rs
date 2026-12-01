//! Tests for the core DNSSEC record views, canonicalization and signature
//! helpers, split by responsibility so no source file exceeds the project's
//! 800-line limit.

use crate::dnssec::crypto::{CryptoError, DsDigest, SignatureVerifier};
use crate::{Class, Name, RData, ResourceRecord};

// Re-export the parent DNSSEC scope and the primitive imports above so the
// child test modules can keep the same `use super::*;` style the inline
// `mod tests` used.
pub(crate) use super::{
    CanonicalError, Dnskey, DnskeyAuthenticationError, Ds, Rrsig, SignatureError,
};
pub(crate) use crate::dnssec::crypto::{self};

mod records;
mod rrsig;
