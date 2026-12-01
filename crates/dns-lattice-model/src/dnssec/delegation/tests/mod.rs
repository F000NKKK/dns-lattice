//! Tests for DS RRset authentication and positive delegation proofs.
//!
//! Split by responsibility so no test file exceeds the project's 800-line
//! limit. This module re-exports the shared parent scope and helper imports so
//! the child test modules keep the same `use super::*;` style the former
//! inline `mod tests` used.

pub(crate) use super::*;
pub(crate) use crate::dnssec::crypto::{CryptoError, RingVerifier, Sha256Digest};
pub(crate) use crate::{Class, Name, RData, RecordType, ResourceRecord};
pub(crate) use ring::signature::{Ed25519KeyPair, KeyPair};

mod chain;
mod common;
mod denial;
mod ds_rrset;
