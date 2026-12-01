//! DNSSEC wire-record and limited proof helpers. These do not implement a
//! complete DNSSEC response validator or establish zone authority on their own.
//!
//! DNSKEY, DS, RRSIG, NSEC and NSEC3 remain `RData::Unknown` in the message
//! model. The views retain raw data and own decoded domain names where needed.
//!
//! The record views, canonicalization and error types are split across
//! private `records`, `rrsig` and `canonical` submodules and re-exported
//! here, so all existing `dnssec::{ ... }` paths are unchanged.

/// Immutable, in-memory DNSSEC trust anchors (opt-in `dnssec-validation`).
#[cfg(feature = "dnssec-validation")]
pub mod anchors;
/// Cache lifetime calculations for authenticated negative answers.
pub mod cache;
/// DNSSEC canonical name and RDATA encoding used by RRSIG signed data.
mod canonical;
/// DNSSEC validation configuration and algorithm policy (opt-in
/// `dnssec-validation`). This defines configuration only; it does not
/// perform validation, discovery, or resolver integration.
#[cfg(feature = "dnssec-validation")]
pub mod config;
/// Runtime-independent signature backend interface and implementations.
pub mod crypto;
/// Verification of signed delegation records with an authenticated parent key.
pub mod delegation;
/// NSEC record parsing and canonical name-range helpers.
pub mod nsec;
/// NSEC3 wire-record parsing; parsing does not authenticate denial proofs.
pub mod nsec3;
/// DNSKEY and DS RDATA views and DNSKEY-RRset authentication.
mod records;
/// Strict checks for supported DNS response shapes.
pub mod response;
/// RRSIG RDATA view, signed-data canonicalization, and signature checks.
mod rrsig;
#[cfg(all(test, feature = "dnssec-ring"))]
#[path = "dnssec/testdata/vectors.rs"]
mod test_support;
#[cfg(test)]
mod tests;
mod type_bitmap;

pub use self::canonical::CanonicalError;
pub(crate) use self::canonical::canonical_name;
pub use self::records::{Dnskey, DnskeyAuthenticationError, Ds};
pub use self::rrsig::{Rrsig, SignatureError};
