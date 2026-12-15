<div align="center">

# 🧩 dns-lattice-model

### The DNS Message, Domain Matcher, and Split-DNS Policy Model for DNS Lattice

[![crates.io](https://img.shields.io/crates/v/dns-lattice-model.svg?cacheSeconds=86400)](https://crates.io/crates/dns-lattice-model)
[![docs.rs](https://img.shields.io/docsrs/dns-lattice-model?cacheSeconds=86400)](https://docs.rs/dns-lattice-model)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://github.com/F000NKKK/dns-lattice/blob/main/LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-lightgrey.svg)](https://github.com/F000NKKK/dns-lattice)

[Overview](#-overview) • [Features](#-key-features)
• [Installation](#-installation) • [Quick Start](#-quick-start)

</div>

---

## 📖 Overview

The DNS message, zone/domain matcher, and policy model for
[DNS Lattice](https://github.com/F000NKKK/dns-lattice). No network I/O, no
operating-system dependency.

> Most applications should use these types through the
> [`dns-lattice`](https://crates.io/crates/dns-lattice) facade crate (as
> `dns_lattice::model`) rather than depending on this crate directly. Depend
> on it directly when implementing a component that needs the DNS model
> without the rest of `dns-lattice`.

## 🌟 Key Features

- ✅ **`message`**: a hand-rolled DNS message model (`Header`, `Question`,
  `ResourceRecord`, `Message`) with wire encode/decode.
  Unreleased `main` adds `Message::encode_into_slice(&mut [u8])`, which
  writes directly into initialized caller-owned storage, returning its
  written length without allocating a wire buffer. An undersized slice
  returns `Error::MessageTooLong`; on error discard the written prefix.
  The existing `Vec` encoder shares the same wire implementation.
  Unreleased `MessageRef`, `QuestionRef`, `RecordRef` and `NameRef` borrow
  the original packet. Names follow compression pointers without expanding
  them into new storage; RDATA is a slice of the original packet. The
  structural view is not a replacement for type-specific DNS validation.
- ✅ **`record`**: DNS record types and resource-data (`RecordType`, `Class`,
  `RData`). DNSSEC-specific record types currently remain raw unknown records.
  The published release does not perform DNSSEC validation; unreleased `main`
  includes the limited verification helpers described below.
  The published `Header` does not retain DNSSEC AD and CD flags during wire
  decoding; unreleased `main` preserves them without validating DNSSEC.
- **Unreleased `main`:** `dnssec::Dnskey`, `dnssec::Ds` and `dnssec::Rrsig`
  parse their respective RDATA, including DNSKEY key-tag calculation. The
  `DsDigest` trait supports pluggable DS matching; optional `dnssec-sha2`
  provides SHA-256 and SHA-384. `Rrsig::signed_data` canonicalizes supported RRsets; raw types
  other than DS, DNSKEY, NSEC and NSEC3 are rejected. `dnssec::nsec` parses NSEC
  bitmaps and compares name intervals. `NodataProof` verifies a narrow
  exact-owner NSEC NODATA case with a supplied positive chain.
  `InsecureDelegationProof` checks the exact-owner NSEC unsigned-delegation
  case. `ApexNxdomainProof` handles NXDOMAIN only when the closest encloser
  is the zone apex. `EncloserNxdomainProof` also accepts a closest encloser
  authenticated by its own NSEC; empty nonterminals and general wildcard
  proofs are not implemented by those helpers. `dnssec::nsec3` parses
  RDATA, including empty type bitmaps. `Nsec3Hasher` and the optional ring
  SHA-1 backend hash names with a caller-specified iteration limit; hashing
  does not establish trust or validate a denial proof. Owner-label decoding
  and hash-interval comparisons are also available independently.
  `Nsec3NodataProof` verifies a restricted signed exact-name NODATA case;
  `Nsec3NxdomainProof` verifies a supplied closest encloser and both denial
  intervals. `OptOutDelegationProof` checks opt-out evidence when the caller
  has already established the delegation. General DS, delegation and wildcard
  validation remain unsupported.
  `dnssec::response::verify_direct_positive` validates a strict direct positive
  response against supplied proof material; it does not authenticate authority
  or additional sections or calculate the complete trust-chain cache lifetime.
  `verify_direct_positive_with_chain_ttl` also applies supplied chain signature
  TTLs; the trust-anchor lifetime and local policy remain caller responsibilities.
  `Nsec3NodataResponseProof` checks a restricted NSEC3 NODATA response with
  signed SOA and denial evidence and computes its bounded negative TTL.
  `Rrsig::authenticated_ttl` computes the cache limit for an already verified
  RRset and signature. `dnssec::cache::authenticated_negative_ttl` combines
  the SOA limits with supplied proof and chain lifetimes; validating those
  inputs and applying local cache policy remain the caller's responsibility.
  `authenticated_chain_ttl` calculates the minimum lifetime of previously
  authenticated DS and DNSKEY steps and their signatures.
  With `dnssec-validation`, `dnssec::validator::validate_response` composes the
  helpers into one complete offline classification over evidence the caller
  already holds: non-exhaustive `Secure`/`Insecure`/`Bogus`/`Indeterminate`
  with a deterministic coarse reason, supplied chain, positive and wildcard
  CNAME/DNAME answers, and authenticated NSEC/NSEC3 NXDOMAIN/NODATA and opt-out.
  It performs no discovery, flag handling or caching. DNAME RDATA remains a raw
  unknown record but is decoded strictly before alias substitution. Fixed caps
  are 8 RRSIGs per RRset, 2 DNSKEY key-tag candidates, 32-zone chains and 64
  aliases; configurable per-validation budgets default to 512 DNSSEC records,
  1 MiB of canonical DNSSEC bytes and 4096 work units. The NSEC3 iteration limit
  defaults to 100, is configurable up to the 16-bit wire maximum with no fixed
  application ceiling, and an over-limit record is `Indeterminate`, never
  `Insecure`. Validating resolver discovery, AD/CD/DO handling and cache
  integration are not part of this crate.
  A `SignatureVerifier` trait allows
  alternative implementations; the `dnssec-ring` backend verifies RSA/SHA-256,
  RSA/SHA-512, Ed25519 and ECDSA P-256/P-384
  signatures, with optional validity-period checking.
  `Ds::verify_dnskey_rrset` checks a DNSKEY RRset against one
  caller-authenticated DS and a current RRSIG. These helpers do not
  authenticate the DS or establish a complete chain of trust.
  `delegation::verify_ds_rrset` verifies signed child DS records against a
  previously authenticated parent DNSKEY; the caller establishes delegation.
  `DelegationProof` combines this with the child DNSKEY check for one positive
  delegation; digest preference and zone-cut verification remain with the caller.
  `verify_positive_chain` checks a caller-supplied sequence from a trusted
  DNSKEY, without discovering records or validating the final answer.
  `PositiveAnswerProof` additionally checks a directly answered, non-wildcard
  RRset. An empty chain uses the trusted anchor key directly, including for
  NSEC proofs. The caller must establish zone cuts and the final zone's authority;
  negative answers, wildcard proofs, alias chains and cache lifetimes remain
  outside this helper.
- ✅ **`edns`**: EDNS(0) parameters (`Edns`, `EdnsOption`) read and written
  through `Message::edns` / `Message::set_edns`. The OPT pseudo-record stays
  an ordinary additional record, and options are kept as raw code/data pairs.
  Re-encoding a message does not preserve its original name compression, and
  non-OPT TTLs with the high bit set are normalized to zero.
- ✅ **`matcher`**: a zone/domain matcher (`DomainPattern`,
  `DomainMatcher<T>`) with deterministic exact/suffix/wildcard precedence.
- ✅ **`policy`**: split-DNS policy types (`UpstreamGroupId`,
  `SplitDnsPolicy`) built on the matcher.

The default build depends only on
[`dns-lattice-core`](https://crates.io/crates/dns-lattice-core). The
`dnssec-sha2` helper feature enables SHA-256/SHA-384 DS matching; `dnssec-ring`
enables ring-based signature verification and the legacy SHA-1 DS digest. The
default-off `dnssec-validation` feature enables both helpers and exposes the
`dnssec::anchors`, `dnssec::config` and complete offline `dnssec::validator`
APIs; helper-only features do not enable those APIs. Supported validation-only DNSKEY algorithms are RSA/SHA-1 (5, 7),
RSA/SHA-256 (8), RSA/SHA-512 (10), ECDSA P-256/P-384 (13, 14) and Ed25519
(15). Supported DS digests are SHA-1 (1), SHA-256 (2) and SHA-384 (4). RSA
verification accepts 1024–8192-bit moduli; ECDSA uses fixed-width `r||s`
encoding. RSA/SHA-1 algorithms 5/7 are used only for verification, and digest
type 1 only for DS matching, never DS generation. Directly configured trust
anchors accept DNSKEY algorithms 8, 10, 13, 14 and 15; legacy 5/7 apply to
received validation data, not anchor keys. This crate provides no signing or
DS-generation API. Digest type 3 and algorithms 1, 3, 6, 12 and 16 are
unsupported; Ed448 (16) is an explicit compatibility deviation.

## 📦 Installation

The EDNS API described above is available starting with version `1.2`.

```toml
[dependencies]
dns-lattice-model = "1.2"
```

## 🎓 Quick Start

```rust
use dns_lattice_model::{DomainPattern, Name, SplitDnsPolicy, UpstreamGroupId};

let policy = SplitDnsPolicy::builder()
    .rule(DomainPattern::parse("corp.internal").unwrap(), UpstreamGroupId::new("corp"))
    .default_group(UpstreamGroupId::new("public"))
    .build();

let host = Name::from_ascii("git.corp.internal").unwrap();
assert_eq!(policy.resolve_group(&host), Some(&UpstreamGroupId::new("corp")));

let other = Name::from_ascii("example.org").unwrap();
assert_eq!(policy.resolve_group(&other), Some(&UpstreamGroupId::new("public")));
```

`DomainPattern::parse` turns `"*.example.com"` into a wildcard pattern and
anything else into a suffix pattern; `DomainPattern::exact` matches one name
only.

## 🎯 Matching Precedence

Matching is case-insensitive. An exact rule beats every suffix and wildcard
rule. Between suffix rules, or between wildcard rules, the rule with the most
labels wins. Equal kind and label-count ties keep insertion order: the first
inserted rule wins.

## 🧪 Hardening

Deterministic tests cover message parsing, compression bounds, and matcher
precedence without introducing network or OS responsibilities into this crate.

## 📌 Status

**Stable `1.x` releases are published** on crates.io. The public model is
frozen; ordinary SemVer guarantees apply within the `1.x` line — a breaking
change requires an explicit major version bump.

## 📖 Documentation

- **API reference**: [docs.rs/dns-lattice-model](https://docs.rs/dns-lattice-model)
- **Project**: [github.com/F000NKKK/dns-lattice](https://github.com/F000NKKK/dns-lattice)

## 📄 License

Licensed under the [Mozilla Public License 2.0](https://github.com/F000NKKK/dns-lattice/blob/main/LICENSE).
