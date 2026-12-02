//! DNSSEC wire-record and limited proof helpers. The opt-in
//! `dnssec-validation` feature additionally provides the complete offline
//! validator in [`validator`], which composes these helpers over supplied
//! evidence; the helpers alone do not establish zone authority.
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
/// Strict DNAME target decoding (crate-private; `RData` stays unchanged).
mod dname;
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
/// Complete offline validation of supplied DNSSEC evidence (opt-in
/// `dnssec-validation`).
///
/// Consumes an already-received message, its supplied trust chain and its
/// denial-of-existence proofs, and classifies the result as
/// [`validator::ValidationState::Secure`], `Insecure`, `Bogus` or
/// `Indeterminate`. It performs no network I/O, no record discovery, no
/// resolver flag handling and no cache integration; those are separate
/// integrations. See [`validator::validate_response`].
#[cfg(feature = "dnssec-validation")]
pub mod validator;

pub use self::canonical::CanonicalError;
pub(crate) use self::canonical::canonical_name;
pub use self::records::{Dnskey, DnskeyAuthenticationError, Ds};
pub use self::rrsig::{Rrsig, SignatureError};
