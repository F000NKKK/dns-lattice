# DNS Lattice roadmap

This roadmap sequences the design in `ARCHITECTURE.md`. It is the source of
current stage facts referenced by `index.md`, `AGENTS.md`, and the
repository's agent role profiles. Update this file whenever a stage starts,
completes, or changes scope, and keep it consistent with `ROADMAP.ru.md`.

Each stage below is broken down into one or more bounded implementation
slices when work starts; this file tracks stage-level status only, not
individual slices.

## Current work

- **Executor independence (active):** remove the Tokio requirement from the
  library's network I/O, scheduling and timers; internal notifications and
  stream channels have begun moving to runtime-independent primitives. The
  resolver's background tasks and timers now use an application-supplied
  executor; caller-driven UDP and TCP backends are available, with optional
  sequential TCP connection reuse, an optional `async-io` provider and
  `futures-rustls` TLS over caller-provided streams.
  Existing network backends and listeners are gated by the default
  `tokio-runtime` feature; the new UDP/TCP/TLS path builds without Tokio.
- **TLS provider selection (active):** `tls-ring` selects ring without
  AWS-LC when default features are disabled. Cross-platform validation of
  both providers remains in progress.
- **DNSSEC validation (active):** DNSKEY/DS/RRSIG RDATA parsing, key-tag calculation,
  pluggable SHA-256/SHA-384 DS matching, and canonicalization of supported RRsets are
  implemented. Pluggable signature verification with an optional ring
  RSA/SHA-256, RSA/SHA-512, Ed25519 and ECDSA P-256/P-384 backend and validity-period checks is
  available. Low-level helpers verify supplied positive chains, restricted
  NSEC/NSEC3 denial and some response shapes. Automated record discovery,
  trust-anchor management, complete answer validation and resolver/cache
  integration remain outstanding. `DirectAnchorBackend` validates only direct
  positive answers at one explicitly trusted key owner, bypasses the shared
  cache and offers an optional restricted verified-answer cache.
  An EDNS DO bit or an upstream AD bit alone is not validation.

The stages below are historical milestones; the published crates are at
`1.2.0`.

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

Explicitly deferred:

- System resolver configuration and OS-level network configuration, which
  remain outside this crate's authority.

## Stage status legend

- `planned` — scoped here, work not yet started.
- `active` — work is in progress.
- `done` — the task's verification gates all passed and the work merged.

## Stage 0.0 — Audit, roadmap, architecture baseline

Status: done (this document and `ARCHITECTURE.md` are its output)

- Inventory the repository's current bootstrap state (this stage's audit).
- Record dependency direction and API boundaries against the other Lattice
  crates (see `ARCHITECTURE.md`).
- Establish the target module layout, data flow, and non-goals so stage 0.1
  has a design to implement against instead of inventing scope mid-slice.
- Non-goal: no source code, no public API, no crate release.

## Stage 0.1 — Core model

Status: done

- DNS message model: query, answer, record types needed by the engine
  (evaluate reuse of an existing DNS protocol crate vs. hand-rolled types;
  record the decision as an ADR).
- Zone/domain matcher type (exact, suffix, wildcard) with deterministic
  precedence rules.
- Policy/configuration types consumed by the engine and by hooks.
- Deterministic unit tests for matcher precedence and message
  encode/decode round-trips.
- Non-goal: no network I/O, no cache, no Fake IP.

## Stage 0.2 — Resolver engine and static split DNS

Status: done

- Resolver entry point: construct from config, resolve one query, shut down.
- Static split-DNS routing: match a query to an upstream group via the
  stage 0.1 matcher.
- In-memory answer cache respecting TTL, including negative caching.
- Fake in-process upstream backend for deterministic tests (ordinary tests
  use no real network, per repository CI policy).
- Non-goal: no real network transport yet, no dynamic hooks, no inbound
  server listener (the resolver is exercised in-process only at this
  stage).

## Stage 0.3 — Upstream transport backends and server listener

Status: done

- `upstream` backend trait stabilized (from `ARCHITECTURE.md`). Done.
- UDP and TCP upstream backends (baseline, no TLS/QUIC dependency). Done.
- DoT and DoH upstream backends behind explicit Cargo features. Done.
- DoQ upstream backend behind an explicit Cargo feature, if a maintained
  QUIC/HTTP-3 dependency is available for all target platforms; otherwise
  record the gap as an ADR and defer. Done — `quinn` cleared the bar; the
  `doq` Cargo feature landed (`DoqBackend`/`DoqBackendConfig`).
- Fallback/failover across upstreams within a group (see the failure-flow
  diagram in `ARCHITECTURE.md`). Done.
- `server` inbound listener: UDP and TCP first, matching the crate's
  Kestrel-style embeddable-server goal from `ARCHITECTURE.md`; DoT/DoH/DoQ
  listeners behind the same Cargo features as their upstream counterparts.
  UDP/TCP baseline done (`Server`/`ServerBuilder`); DoT listener done
  (`ServerBuilder::dot_addr`, `dot` Cargo feature); DoQ listener done
  (`ServerBuilder::doq_addr`, `doq` Cargo feature); DoH listeners done:
  TCP `ServerBuilder::doh_addr` supports ALPN-negotiated HTTP/1.1 and HTTP/2
  over TLS 1.2/1.3, while QUIC `ServerBuilder::doh3_addr` supports HTTP/3
  with ALPN `h3` and TLS 1.3 (`doh` Cargo feature). Final cross-platform
  verification passed.
- Non-goal: no platform-specific privileged transport (e.g. raw sockets,
  binding privileged ports) — that stays the composing application's
  responsibility, typically via `net-lattice`.

## Stage 0.4 — Fake IP

Status: completed and published in 0.4.0

- Implemented: deterministic allocation of synthetic IPv4/IPv6 addresses per
  domain, reverse lookup (address -> domain), explicit not-found handling,
  per-family LRU eviction on pool exhaustion, TTL expiry, and caller-owned
  in-memory snapshot/restore of live mappings.
- `FakeIpPolicy` plus `ResolverBuilder::fake_ip` explicitly enable local
  behavior: matching IN A/AAAA queries synthesize an address, while canonical
  in-range IN PTR queries return the live name or NXDOMAIN. These local
  answers bypass the ordinary cache/upstreams and advertise no more than the
  mapping's remaining lifetime.
- Snapshot/restore remains caller-owned, process-local in-memory state; this
  crate supplies no serialization or durable persistence. DNS Lattice has no
  direct dependency on `tunnel-lattice`; composition belongs above this crate.
- Release validation, package reconciliation, and independent review completed
  before publication.

## Stage 0.5 — Dynamic routing hooks

Status: done; published in 0.5.0

- Implemented on `main`: `hooks::RouteHook` lets a caller (e.g.
  `flow-lattice`) select one existing upstream group per ordinary query
  without a compile-time dependency from `dns-lattice` on that caller.
- Explicit resolver precedence: terminal Fake IP local synthesis, static
  split-DNS candidate, optional hook `Use`/`Abstain`, selected-group
  validation, route-scoped cache, then ordered upstream failover. Hook errors
  and invalid selected groups do not silently fall back.
- The hook is intentionally one-at-a-time and selection-only: no multiple
  hook composition, response rewrite, cache-policy override, resolver
  re-entry, or OS/network side effect is in scope. Hook implementations own
  timeout, retry, and cancellation cleanup.
- Stage verification, public documentation/package reconciliation, independent
  review, and release validation are complete.

## Stage 0.6 — Hardening and platform validation

Status: done; prepared for the 0.6.0 release

- Linux/Windows/macOS CI exercises every supported feature selection with
  strict per-feature rustdoc checks; package contents and release-automation
  regression are also checked hermetically.
- Deterministic property-style coverage protects message parsing/compression
  bounds, matcher precedence, resolver cache identity, and Fake IP
  expiry/eviction invariants.
- Opt-in `observability::ObservabilitySink` emits immutable, bounded
  query/cache/route/hook/upstream/terminal events without client data,
  handles, or authority over resolution.
- External cross-platform verification is complete: the final stage-0.6
  `main` CI run passed the workspace checks on Linux, Windows, and macOS;
  `no-default-features`, `dot`, `doh`, `doq`, and `all-features` facade
  matrices; strict rustdoc; package listing; and release-automation smoke.
- English/Russian public documentation, crate READMEs, CHANGELOG, SECURITY,
  SUPPORT, CONTRIBUTING, architecture/status summaries, and release guidance
  are reconciled as part of the stage-0.6 release preparation.
- Stage 0.6 is complete and was released; later work is tracked separately.

## Stage 1.0 — Stable public API and first stable release

Status: done; published as `1.0.0`

- Public API frozen; SemVer commitment recorded — within the `1.x` line,
  additive changes are minor releases, fixes are patch releases, and a
  breaking change requires an explicit major version bump.
- Full rustdoc coverage enforced (`#![warn(missing_docs)]` on every
  publishable crate; 0 warnings under strict rustdoc).
- `cargo package` verified for every crate; docs.rs build verified.
- `dns-lattice`, `dns-lattice-core`, and `dns-lattice-model` published as
  `1.0.0` on crates.io.

## Explicitly out of scope for this crate's roadmap

- OS-level DNS configuration mutation — tracked in `net-lattice`.
- Rule-syntax compilation — tracked in `flow-lattice`.
- TUN/TAP device management and packet forwarding.
- Cross-crate composition and application wiring — tracked in `sdk-lattice`.
