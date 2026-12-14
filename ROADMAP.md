# DNS Lattice roadmap

This roadmap sequences the design in `ARCHITECTURE.md`. It is the source of
current stage facts referenced by `index.md`, `AGENTS.md`, and the
repository's agent role profiles. Update this file whenever a stage starts,
completes, or changes scope, and keep it consistent with `ROADMAP.ru.md`.

Implementation tasks and their progress live in the DL YouTrack project. This
roadmap records the current release scope and its high-level status.

## Current work toward 2.0.0

- **Executor independence (active):** remove the Tokio requirement from the
  library's network I/O, scheduling and timers; internal notifications and
  stream channels have begun moving to runtime-independent primitives. The
  resolver's background tasks and timers now use an application-supplied
  executor; caller-driven UDP and TCP backends are available, with optional
  sequential TCP connection reuse. Native UDP, TCP and DoT now use Async,
  Transport and TLS Lattice; the earlier async-io and futures-rustls
  adapters are removed from the workspace. The legacy Tokio backends
  and listeners are still opt-in. Tokio fixtures and compatibility
  transports remain to be migrated.
- **TLS provider selection (active):** `tls-ring` selects ring without
  AWS-LC when default features are disabled. Cross-platform validation of
  both providers remains in progress.
- **DNSSEC validation (active):** DNSKEY/DS/RRSIG RDATA parsing, key-tag
  calculation, DS matching, canonicalization, signature verification and
  restricted positive/denial-proof helpers are implemented. The default-off
  `dnssec-validation` feature provides immutable trust-anchor and algorithm
  configuration foundations plus the complete offline `dnssec::validator` over
  supplied evidence: non-exhaustive Secure/Insecure/Bogus/Indeterminate results,
  positive and wildcard CNAME/DNAME answers, authenticated NSEC/NSEC3
  NXDOMAIN/NODATA and opt-out, and fixed caps with configurable per-validation
  budgets. Automatic record discovery through the selected upstream group and
  resolver/cache integration are not wired yet, so full resolver validation is
  not claimed. The required validation-only matrix is DNSKEY algorithms
  5/7/8/10/13/14/15 and DS digest types 1/2/4; signing and DS generation are
  excluded, Ed448 (16) remains an explicit compatibility deviation.
  `DirectAnchorBackend` validates only direct positive answers at one
  explicitly trusted key owner, bypasses the shared cache and offers an
  optional restricted verified-answer cache. An EDNS DO bit or an upstream AD
  bit alone is not validation.

## Native parity order

The [native parity gates](NATIVE-PARITY.md) track the 1.2 feature set first,
then DNSSEC and the remaining Hickory conformance work. Establish a failing
contract test for each gap before replacing the compatibility path. This order
does not waive cross-platform, test or dependency requirements.

## 2.0.0 release scope

Status: active — scope frozen for planning on 2026-12-01; release work is not
complete. The published crates remain at `1.2.0`. The user authorized a 2.0
target and breaking public API changes; no 2.0 version bump, tag or release
candidate has been prepared.

In scope:

- Complete the executor-independent transport/server paths and TLS-provider
  selection, including the supported cross-platform feature matrix.
- Complete and review the 2.0 typed DNS record model for SVCB, HTTPS, CAA and
  TLSA, preserving exact unknown-record round trips and documenting migration
  from exhaustive 1.x enums.
- Close the selected resolver-parity gaps: server lifecycle/hardening,
  opt-in local empty NOERROR/NODATA for matching Fake-IP HTTPS/SVCB queries
  (disabled by default; disabled/unmatched/non-IN queries continue upstream),
  failover policy and hot-path performance.
- Ship full DNSSEC resolver validation (RFC 4034/4035): record discovery,
  trust-anchor management, complete chain, answer and negative-response
  validation, and integration with the resolver and its response cache. The
  currently implemented restricted DNSSEC helpers become building blocks of
  this work and must not be described as complete validation on their own.
  In 2.x, validation and targeted discovery use the configured upstream group;
  this remains a forwarding resolver and does not iteratively walk root,
  TLD and authoritative servers.
- Reach exhaustive Hickory test-coverage parity and run a dedicated fuzz/soak
  program; normal correctness/security review and cross-platform CI remain
  release gates.
- Finish reproducible comparisons against Hickory 0.26.x for client resolver
  transports, forwarding-server scenarios, cache behavior and pooled upstreams.
  Every published scenario row must meet the recorded comparison bar or have
  an explicitly documented, tracked gap.
- Reconcile English/Russian API, migration, security and release documentation;
  complete independent review, strict tests/lints/docs/package checks and
  Linux/Windows/macOS CI before preparing a release candidate.

## Explicitly out of scope for this crate's roadmap

- OS-level DNS configuration mutation — tracked in `net-lattice`.
- Rule-syntax compilation — tracked in `flow-lattice`.
- TUN/TAP device management and packet forwarding.
- Cross-crate composition and application wiring — tracked in `sdk-lattice`.

## Future direction: 3.0.0 (planned, not yet scoped)

- Add an iterative recursive resolver that can walk delegations from root
  through TLD to authoritative servers, with configurable resolution/route
  overrides and related recursion controls.
- This is a planned product direction only. The 3.0 release scope, ADRs,
  acceptance criteria and schedule will be defined after 2.0; no 3.0 tasks or
  release date are committed yet.
