# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Serve DoH GET and POST over native HTTP/2 with required h2 ALPN, one request per connection, and a bounded HTTP exchange. Reuse the HTTP/1.1 listener’s DNS request and response policy.

- Add native outbound DoH GET and POST over HTTP/2 using HTTP Lattice and required h2 ALPN. Each request opens its own authenticated connection; no HTTP/1 fallback.

- Serve DNS-over-HTTPS GET and POST on native HTTP/1.1 via Transport, TLS and HTTP Lattice, with bounded admission, message sizes and deadlines. No Hyper or Tokio is used for this listener.

- Skip full DNS decoding for UDP replies with an incomplete header, the wrong ID or question count, or no response bit. Matching replies still undergo full decoding and validation.

- Report truncated framed DNS answers as upstream failures, including when a UDP query already fell back to TCP. Do not retry the same truncated stream exchange.

- Native HTTP/1.1 DoH clients can select GET as well as POST without an extra encoding dependency. The TLS-backed POST path remains the default.

- Remove the unreleased `async-io` and `tls-stream` adapters and their features.
  Use `native-transport` with `lattice-tls-ring` or `lattice-tls-aws-lc`
  for UDP, TCP and DoT. Tests keep listener capacity, shutdown cancellation
  and TLS handshake expiry covered on the native Async Lattice path.

- Opt-in DNS-over-HTTPS POST via HTTP Lattice's own HTTP/1.1 codec and TLS Lattice, with bounded response and shared deadline. No additional HTTP engine in DNS.

- Pipelined DoT over the explicit TLS Lattice duplex driver. Split stream providers now return typed `OpenedStream` values with optional protocol drivers, owned and cancelled by the common connection pool. Direct TCP providers require no extra task.

- Add opt-in bounded sequential DoT session reuse, sharing the generic idle pool with plain streams. Admission and expiry use the injected clock; failures and cancelled exchanges discard sessions without replay. The TLS full-duplex capability contract is available, but its driver is not implemented yet.

- Native DoT listener with bounded concurrent handshakes, independent handshake and frame deadlines, reusable authenticated sessions, and shared TCP/TLS frame processing.
- Fix native TCP test helper visibility and retry shared ephemeral TCP/UDP port allocation in the legacy loopback fixture.

- Initial typed DoT client over TLS Lattice, with explicit certificate policy, one TCP+TLS deadline and a bounded framed exchange. Shared typed framing is reused by inbound TCP. The new path uses no external asynchronous runtime; TLS pooling and migration of legacy encrypted transports are pending.

- Typed inbound TCP serving over Transport Lattice, with reusable receive storage, borrowed frames, bounded concurrency and caller-clock frame deadlines. Responses are written directly without assembling a second full frame.
- Updated DNSSEC validation test fixtures for the canonical packed Name representation.

- Shared Transport Lattice UDP upstream and inbound datagram listener, with native connected-peer filtering, truncation rejection, deadline enforcement and UDP-to-TCP fallback tests.

- Add `lattice-transport` for generic TCP connectors and `native-transport` for Linux TCP with the Async Lattice runtime. The new path reuses the DNS pipelined pool without a production Tokio or async-io dependency; existing optional transports are not yet migrated.

- Runtime-neutral DoH supports owned wire queries, bounded streaming body
  assembly and an optional application timer enforcing a strict outer
  request deadline. Existing borrowed transports remain compatible, and
  late responses are rejected even without the optional timer.

- Reactor I/O deadlines use a concrete `Clock` without boxing timers.
  The TLS connection path enforces one strict outer deadline over raw connect
  and handshake, including unresponsive application-provided raw connectors.

- Added `PipelinedTlsProvider` for executor-independent DoT, sharing the
  sequential TLS provider's connection and certificate-verification path.
  The TLS read and write halves use the existing pooled DNS engine; tests
  cover reordered TLS responses and rejection of an incorrect server name.

- Added `AsyncIoTcpProvider` for the shared pipelined backend. Both halves
  share one reactor-registered socket; reads append directly into initialized
  spare capacity and writes borrow the queued frame. Applications supply the
  runtime, with no Tokio dependency required by the TCP transport.

- Exposed a runtime-neutral `PipelinedStreamBackend` and split-stream provider
  contract. TCP/DoT legacy clients use the same engine; pool configuration,
  scheduling, query routing and retry logic compile without `tokio-runtime`.

- Pool admission, connection creation and maintenance now share a generic
  runtime that implements Async Lattice `Clock` and `TaskSpawner`. The pool
  retains concrete task guards; legacy clients retain their Tokio defaults.

- Pool timestamps use standard monotonic instants, with the shared Async
  Lattice `Clock` contract supplying time, maintenance timers and strict
  deadlines. Legacy callers can still pass their Tokio instants at the
  boundary. The multiplex writer uses the same typed clock interface.

- The multiplex writer now uses only Async Lattice I/O, FIFO and strict
  caller-clock deadlines. Closing a connection cancels a pending write
  without waiting for its timer. The legacy transport supplies the clock
  and timer adapter; independent tests cover short writes, closure and
  timeout. Updated the Async Lattice pin to include upstream CI corrections.

- Extracted the pipelined request registry, cancellation and response reader
  into a runtime-neutral module with an explicit cancellation clock. Legacy
  TCP/DoT reuses that module. Tests exercise fragmented, reordered responses
  without starting Tokio, including the no-default-features test build.

- Pipelined TCP/DoT read and write loops now use Async Lattice's typed
  borrowed-buffer I/O contracts. The Tokio bridge retains direct buffer
  append and delegates partial-write handling to the shared implementation.

- Pool admission, connect waiting and stream read/write deadlines now use
  Async Lattice's concrete timer race and strict clock predicate through
  the legacy clock adapter. Tokio virtual time is retained for compatibility;
  expired requests cannot acquire a lease or accept a ready late response.

- Pool connect/maintenance tasks and TCP/DoT reader/writer scheduling now
  pass through Async Lattice's typed `TaskSpawner` contract. The legacy
  adapter passes concrete futures directly to Tokio without an extra box.
  The janitor also uses the shared `select!` macro.

- TCP/DoT pool tasks and the legacy HTTP/3 driver share Async Lattice's
  generic task cancellation guard. The Tokio adapter retains its concrete
  abort handle without a boxed task or cloned handle; test executors use
  the same adapter contract.

- Pipelined TCP/DoT writing now moves frames through Async Lattice's bounded
  FIFO and uses its biased `select!` macro for shutdown-aware receive and
  read. Queue publication and writer wakeups no longer run under the
  pending-table mutex. Bounded batch coalescing remains unchanged.

- The pipelined TCP/DoT transport uses Async Lattice move-only oneshot
  delivery and allocation-free future races for reader/writer shutdown.
  Shutdown is checked before starting another I/O operation. Existing
  pipelined tests are separated from the production stream implementation.

- Inbound and outbound runtime-neutral DNS streams share a deadline-aware
  frame payload reader. The legacy pipelined transport uses a shared
  incremental frame visitor that handles fragmented and coalesced frames
  without per-frame allocations. Tests cover arbitrary chunk boundaries,
  maximum wire lengths and incomplete frames without a runtime.

- DNSSEC name construction now uses the checked packed-label model for
  DNAME synthesis, NSEC/NSEC3 denial proofs and wildcard names, preserving
  arbitrary wire label bytes and the 255-byte name limit.
- The multiplexed transport's pending wire-ID table uses standard-library
  instants supplied by its caller rather than Tokio time directly. Its
  expiry tests use explicit timestamps without starting a runtime, while
  the legacy transport can continue supplying converted Tokio instants.

- Runtime-neutral sequential stream connections reuse their receive buffers;
  retained idle capacity is capped at 4096 bytes per connection, with larger
  allocations released before returning to the pool. Applications can call
  `StreamBackend::purge_expired_connections` to remove expired idle entries in
  one pass without starting background tasks or running stream destructors
  under the pool mutex.

- Runtime-neutral streams can set an independent maximum connection lifetime
  via `StreamBackend::with_max_connection_lifetime`. The original connection
  age survives idle reuse, expired connections are not returned to the pool,
  and active exchanges are not interrupted by age. Full idle pools replace
  expired entries with fresh connections without growing or dropping provider
  resources under the mutex.

- Runtime-neutral `StreamBackend::with_max_in_flight` optionally bounds
  active requests, including connection attempts and retries, through the
  shared Async Lattice FIFO semaphore. Waiting consumes the original query
  deadline; cancellation returns permits and removes queued waiters. Stream
  connect and exchange phases use the shared strict absolute deadline race.

- Runtime-neutral UDP exchanges reuse receive storage on EDNS retry and
  release the connected socket and scratch storage before TCP fallback.
  The sequential stream pool drops expired provider-owned connections
  outside its mutex and skips locking when disabled.

- Executor-neutral inbound streams enforce one deadline for the length prefix
  and body, reject late I/O completion, and reuse framing buffers across
  requests. The concurrent UDP listener reuses its receive scratch buffer.

- DomainMatcher and Split DNS resolve rules through exact, suffix and
  wildcard hash indexes instead of scanning the entire rule set.
  Lookups borrow canonical label-aligned keys, allocate no temporary
  heap storage and preserve precedence and duplicate insertion order.
- Aligned runtime dependencies and ecosystem smoke-test revisions with
  the cross-platform CI-verified async-lattice runtime.

- DNS names use one packed, case-preserving allocation instead of a
  vector of separately allocated labels. The root owns no heap storage.
  Parsing and decompression validate names in a bounded stack buffer;
  encoding writes the packed labels directly. Cache accounting now uses
  the compact name size, and `Name::wire_len` exposes the uncompressed
  encoded length.

- Fake IP maintains recency links directly in address records, making LRU
  removal expected constant time. Fully occupied ranges reuse the evicted
  address without probing, and snapshots traverse recency order without
  sorting or a temporary collection.
- Added Fake IP benchmarks for hits, saturated replacement and snapshots
  at 16, 256 and 4096 mappings.

- Fake IP forward and reverse indexes share one immutable name. Existing
  allocations borrow query names; expiry cleanup avoids scratch copies
  and skips scans until the earliest possible expiration.
- DNS wire-ID tombstones are linked in their existing slots, with constant
  expected-time removal and no separate expiry queue. Connection shutdown
  transfers the whole pending table instead of allocating a drain buffer.
  Cancelled waiters are destroyed outside the connection lock.

- DoQ and the caller-provided HTTP backend set the zero transaction ID
  directly in encoded bytes without cloning the decoded query. Pooled
  DoQ and DoH3 borrow their leased connections.
- HTTP/3 response assembly consumes every segment of a borrowed buffer,
  rejects oversize chunks before appending, and avoids temporary contiguous
  byte copies. DoH GET base64url encoding appends directly to URI storage.

- Domain-name equality and hashing borrow labels without allocating lowercase
  copies. Decoding limits section reservations by available input and stops
  overlong name expansion before allocating another label.
- Append encoding preserves the existing prefix on error and applies the DNS
  length limit to the appended message, not the entire destination buffer.
- TCP, DoT and executor-neutral streams encode directly into an owned frame;
  pooled streams move frames into the writer and avoid single-frame copies.
  The lease is borrowed during an attempt, and UDP releases the sent buffer
  before allocating receive storage.

- Cache refreshes reuse the existing key allocation; name encoding shares a
  bounded stack buffer and purge scans slots without a temporary index list.
- Coalesced followers borrow the published result; only the returned response
  needs independently owned data. Disabled observability no longer builds
  events, and response reconstruction does not copy discarded question data.

- Pool maintenance uses shared `ChangeSignal` instead of Tokio Notify.
  Connection changes are notified outside the pool lock. Split pool policy,
  admission, DNS wire-ID tables and regression tests into focused modules.

- TCP/DoT/DoQ/DoH/DoH3 pooled query admission and the DoH cold-start gate
  use Async Lattice FIFO semaphores. The permanent HTTP/1.1 negotiation
  signal is a shared completion instead of a Tokio notification.

- Cache flights, pooled connection completion and stream closure use the
  shared broadcast completion primitive. The async-io adapter uses the
  shared strict deadline race; `event-listener` is test-only.

- Executor contracts, background task ownership, timers and fair semaphores
  now come from the shared `async-lattice` crate. Existing DNS import paths
  re-export the same types; no independent runtime primitives are retained.

### Added

- `dnssec-validation` foundation: an opt-in, default-off `dnssec-validation` Cargo
  feature adds the foundation for full resolver DNSSEC validation without
  changing resolver behavior. `dnssec::anchors::TrustAnchorSet` is an
  immutable, in-memory set bundling the current root KSKs (key tag 20326 for
  the 2018 KSK and 38696 for the 2024 KSK), with programmatic add/replace and
  empty-set rejection; it performs no file or network I/O and no RFC 5011
  automatic rollover. `dnssec::config::{DnssecConfig, DnssecAlgorithm,
  DsDigestType}` expose the validation-only policy for DNSKEY algorithms 5, 7,
  8, 10, 13, 14 and 15 and DS digest types 1, 2 and 4. Legacy RSA/SHA-1 (5/7)
  and SHA-1 DS matching (1) are for verification only; zone signing and DS
  generation are not provided. Directly configured trust anchors accept only
  DNSKEY algorithms 8, 10, 13, 14 and 15; legacy 5/7 remain supported for
  received validation data. Algorithms 1, 3, 6, 12 and 16 are unsupported;
  digest type 3 is unsupported. Ed448 (16) is an explicit compatibility
  deviation from RFC 9904 recommendations. The feature
  enables `dnssec-sha2` and `dnssec-ring`; helper-only features remain
  helper-only. Chain discovery, answer/denial-proof validation and
  resolver/cache integration are not included.

- `dnssec::validator`: the opt-in `dnssec-validation` feature now exposes a
  complete offline validator over supplied evidence. `validate_response`
  returns a non-exhaustive `ValidationState` (`Secure`/`Insecure`/`Bogus`/
  `Indeterminate`) with a deterministic coarse `ValidationReason` and an
  authenticated lifetime. It composes the existing chain/signature/DS/NSEC/
  NSEC3 helpers to authenticate a supplied positive chain and DNSKEY RRsets,
  positive and wildcard CNAME/DNAME answers, and NSEC/NSEC3 NXDOMAIN/NODATA
  and opt-out delegations. Authenticated DS absence and valid opt-out are
  `Insecure`; invalid signatures/chains or conflicting proofs are `Bogus`;
  unsupported, missing or incomplete evidence and exceeded budgets are
  `Indeterminate`. DNAME RDATA (type 39) stays a raw unknown record but is
  decoded strictly before alias synthesis. Fixed caps are 8 RRSIGs per RRset,
  2 DNSKEY key-tag candidates, 32-zone chains and 64 aliases. Non-exhaustive
  `DnssecConfig` builder methods set the effective NSEC3 iteration limit
  (default 100, any `u16`, no fixed application ceiling) and per-validation
  record (512), canonical-byte (1 MiB) and work-unit (4096) budgets; zero
  budgets are rejected. A record above the NSEC3 limit is `Indeterminate`
  before hashing, never `Insecure`. The validator performs no network I/O,
  record discovery, resolver flag handling or cache insertion.

- `ResolverBuilder::fake_ip_https_svcb_nodata` is an opt-in, default-off
  policy that answers a Fake-IP-policy-matched IN HTTPS (type 65) or SVCB
  (type 64) question locally with an empty `NOERROR` (NODATA). The answer is
  terminal before the route hook, cache/coalescing, and any upstream, so real
  `ipv4hint`/`ipv6hint` values cannot bypass the Fake IP mapping. It is
  order-independent in the builder chain, inert unless `.fake_ip` is also
  configured, and preserves normal resolution when disabled, for
  non-matching names, and for non-IN questions. `.fake_ip` and `FakeIpPolicy`
  signatures are unchanged.

- `RequestHandler::serve_datagrams_until` serves UDP queries concurrently
  with an explicit in-flight limit and caller-provided shutdown future. It
  does not spawn tasks and cancels pending work when stopped.

- `RequestHandler::serve_streams_until` serves stream connections
  concurrently with an explicit connection limit, per-connection I/O
  timeouts and a caller-provided shutdown future. It does not spawn tasks;
  per-connection errors do not stop the listener and pending connections
  are cancelled when stopped.

- `HttpBackend` validates DNS-over-HTTPS responses received through a
  caller-provided `DohTransport`. HTTP connection management, TLS policy,
  timeouts and bounded body reading are the transport implementation’s responsibility.

- `RawStreamListener` and `TlsAcceptor` accept DNS-over-TLS connections
  without Tokio using caller-supplied TLS configuration. Handshakes have a
  timeout and may be scheduled independently by the application.

- Runtime-independent `DatagramListener` and `StreamListener` contracts,
  UDP request handling and DNS stream framing, with optional `async-io`
  UDP/TCP listeners. The application controls task scheduling and shutdown.

- `server::RequestHandler` processes UDP and stream DNS wire messages using
  application-owned I/O and scheduling, without Tokio. The UDP listener shares
  its EDNS-aware truncation logic. Stream framing remains the caller’s responsibility.

- `BackgroundExecutor` and `BackgroundTask` let the application supply
  scheduling and timers for resolver prefetch and stale refresh. Configure
  `ResolverBuilder::executor`; without it those background operations do not
  start. This changes the previous implicit Tokio-runtime behavior.
- `DatagramBackend` implements DNS over an application-provided
  `DatagramProvider`/`DatagramSocket`, with response validation, EDNS retry,
  and a supplied stream fallback, without depending on a specific executor.
  The provider now supplies a cancellation-safe `sleep` timer; one timeout
  covers socket setup, exchange, EDNS retry and fallback. Custom provider
  implementations must implement the new method in 2.0.
- `StreamBackend` provides framed DNS over an application-provided
  `StreamProvider`/`ByteStream`, with optional bounded sequential idle
  connection reuse. A reused connection with an I/O failure is retried once
  for QUERY messages; pipelining is not yet available in this backend.
  `StreamProvider` now requires a cancellation-safe `sleep` timer. Connect,
  exchange and retry share `connect_timeout + read_timeout`, with phase caps.
  A timed-out connection is discarded, not pooled or retried.
- The optional `async-io` feature provides a runtime-independent socket and
  timer driver for `DatagramBackend` and `StreamBackend`.
- The optional `tls-stream` feature adds `TlsStreamProvider` using
  `futures-rustls` over a caller-supplied futures I/O stream. Combined with
  `StreamBackend`, it provides framed DNS-over-TLS without Tokio coupling.
- The previous Tokio-based UDP/TCP backends and server are gated behind the
  default `tokio-runtime` feature; `dot`, `doh` and `doq` enable it. Builds
  without default features can use `async-io,tls-stream,tls-ring` without
  Tokio or AWS-LC in their normal dependency tree. This changes the API
  available to existing `--no-default-features` users.
- `Header` preserves DNSSEC AD and CD bits on the wire. Queries carrying
  either bit bypass the answer cache and request coalescing; local and cached
  answers clear AD. This does not implement DNSSEC response validation. The
  new public `Header` fields require a major release of `dns-lattice-model`.
- Model helpers parse DNSKEY, DS and RRSIG RDATA and calculate DNSKEY key tags.
  A pluggable `DsDigest` interface supports optional SHA-256 and SHA-384 DS
  digests through `dnssec-sha2`;
  these helpers do not validate DNSSEC responses or establish trust.
- RRSIG can construct canonical signed data for typed RRsets and raw DS,
  DNSKEY, NSEC or NSEC3 RRsets. Other raw types are rejected until supported explicitly.
- NSEC3 RDATA parsing supports empty type bitmaps and shares bitmap validation
  with NSEC. A pluggable hasher and ring SHA-1 implementation support NSEC3
  name hashing with a caller-specified iteration limit. Full response
  validation is not implemented.
- NSEC3 owner labels can be decoded from base32hex and checked against a
  hash interval; these operations do not authenticate denial proofs.
- `Nsec3NodataProof` verifies a supplied signed exact-name NSEC3 NODATA case;
  DS queries, opt-out, delegation, wildcard and response handling remain outside it.
- `Nsec3NxdomainProof` verifies a caller-supplied closest encloser and both
  denial intervals using signed NSEC3 records, excluding opt-out and aliases.
- `OptOutDelegationProof` verifies opt-out evidence for a delegation already
  established by the caller; it does not discover NS records or validate responses.
- `verify_direct_positive` checks the header, question, complete direct answer
  RRset and a signature against a supplied chain; chain TTL and authority remain
  the caller's responsibility.
- `verify_direct_positive_with_chain_ttl` also bounds the verified answer by
  caller-supplied signature TTLs for every authenticated chain step.
- `Nsec3NodataResponseProof` checks a strict empty-answer NODATA response,
  requires signed NSEC3 and SOA evidence in its authority section, and
  calculates a bounded negative TTL. Trust anchors and zone cuts are supplied.
- `DirectAnchorBackend` validates direct positive answers at a caller-trusted
  DNSKEY owner, fails closed on unsupported/invalid answers and bypasses the
  unvalidated resolver cache. It does not implement general DNSSEC resolution.
  `Error::Dnssec` adds a public enum variant and requires a major release of
  `dns-lattice-core` for exhaustive matches.
- `DirectAnchorBackend::with_cache` enables a separate bounded cache for plain
  no-EDNS validated answers; TTL and wall-clock rollback are checked and stale
  answers are not served.
- `Rrsig::authenticated_ttl` calculates the RFC 4035 cache limit for an
  already authenticated RRset and signature; proof and cache policy may
  impose shorter limits.
- `dnssec::cache::authenticated_negative_ttl` combines SOA negative-cache
  limits with caller-supplied authenticated proof and chain lifetimes.
- `dnssec::cache::authenticated_chain_ttl` bounds an already verified positive
  chain by the TTL and signature lifetime of every DS and DNSKEY RRset.
- Positive-answer and NSEC proof helpers accept an empty delegation chain
  when the trusted DNSKEY directly signs data in the anchor zone.
- NSEC helpers parse type bitmaps and compare canonical name intervals. These
  operations alone do not prove absence or authenticate records.
- `NodataProof` checks a signed, exact-owner NSEC for a missing type and
  CNAME after a supplied positive trust chain. Delegation points, wildcard
  proofs, NXDOMAIN and NSEC3 are not supported by this helper.
- `InsecureDelegationProof` checks an exact-owner signed NSEC for NS present
  and DS/SOA/CNAME/DNAME absent; it does not handle NSEC3 opt-out.
- `ApexNxdomainProof` checks signed NSEC coverage of the next-closer name
  and wildcard when the closest encloser is the authenticated zone apex.
  Other closest-encloser cases, NSEC3 and response validation remain outside it.
- `EncloserNxdomainProof` additionally supports an existing, nonempty
  closest encloser authenticated by its own signed NSEC. It excludes DNAME
  and delegation points; this helper does not validate NSEC3 or full responses.
- RRSIG verification uses a pluggable `SignatureVerifier`; the optional
  `dnssec-ring` backend supports RSA/SHA-256, RSA/SHA-512, Ed25519 and ECDSA
  P-256/P-384. RSA verification accepts 1024–8192-bit moduli. `verify_at` also checks signature
  time using DNS serial arithmetic. Neither check establishes trust.
- `Ds::verify_dnskey_rrset` checks a DNSKEY RRset and its RRSIG against one
  caller-authenticated DS. Parent DS authentication and full DNSSEC chain
  and response validation remain the caller's responsibility.
- `dnssec::delegation::verify_ds_rrset` checks a child DS RRset and its RRSIG
  using a caller-authenticated parent DNSKEY. The caller must establish the
  delegation and parent-key trust independently.
- `DelegationProof` combines signed DS and child DNSKEY checks into one
  positive delegation step with a caller-selected digest. It does not prove
  the zone cut, handle absence of DS, or resolve a complete trust chain.
- `verify_positive_chain` checks a supplied sequence of such steps from a
  trusted DNSKEY and requires each next key to belong to the previously
  authenticated DNSKEY RRset. Record discovery, zone cuts, denial of
  existence and final answer validation remain outside this helper.
- `PositiveAnswerProof` checks one direct, non-wildcard answer RRset against
  a supplied positive chain. Zone cuts, wildcard denial proofs, alias chains,
  negative answers, record discovery and cache lifetimes remain caller duties.
- `NameServerPool` groups upstream backends using a pluggable
  `NameServerBalancer`; `RoundRobin` is the default. Retryable errors try
  the remaining servers in cyclic order. The pool is executor-independent;
  individual backends can still require a runtime.
- TLS provider features select `tls-aws-lc` (default) or `tls-ring`. With
  default features disabled, TLS transports require one of them explicitly.
  WebPKI-root constructors use the installed process provider, falling back
  to the selected provider (AWS-LC when both are selected).
- Resolver cache benchmarks now include direct `hickory` `ResponseCache`
  `update` and `get` rows. The update case replaces an already warmed entry;
  it is not a cold-insert measurement. This benchmark workspace is outside the
  published crates and does not change resolver runtime behavior or API.

- `RecordType` and `RData` carry typed SVCB (64), HTTPS (65), CAA (257) and
  TLSA (52) records via the new `SvcbRdata`, `SvcParam`, `CaaRdata` and
  `TlsaRdata` types, with `SvcbRdata::param` for key lookup. Both enums are
  now `#[non_exhaustive]`. Every other record type still round-trips through
  `RecordType::Other` / `RData::Unknown` byte for byte.
- SVCB/HTTPS decoding rejects a compressed TargetName, including after one or
  more labels, bounds every field to the record's RDLENGTH, and keeps
  unknown SvcParam keys and values verbatim. `Error::InvalidRData` reports the
  record's actual RTYPE (64 or 65). DNSSEC canonical form lowercases the
  TargetName while keeping the priority and parameter octets.

### Changed

- In-flight cache coalescing uses executor-independent notifications instead
  of a Tokio watch channel. Built-in transports and other resolver features
  still require Tokio.
- Connection-result and stream-close notifications, the stream write queue,
  and per-query response channels no longer depend on Tokio synchronization.
  Stream I/O, task scheduling, and deadlines still require Tokio.

## [1.2.0] - 2026-11-18

### Added

- `ServerBuilder::edns_udp_payload_size` sets the largest UDP answer the
  inbound server sends to an EDNS(0) client and advertises in its OPT
  record. The default is 1232 bytes; smaller values are raised to 512, and
  setting 512 restores the 1.1 UDP answer size.
- `UdpBackend::with_edns_udp_payload_size` makes the UDP upstream backend
  advertise EDNS(0): a query that carries no OPT record is sent with one
  (the given payload size raised to at least 512, DO clear, no options), so
  the upstream may answer with more than 512 bytes over UDP. It is off by
  default. A query that already has an OPT record is sent unchanged; an
  upstream `FORMERR` or `NOTIMP` without an OPT record makes the backend
  retry once without it, within the same timeout; the OPT record is removed
  from the returned answer; an answer with a nonzero extended RCODE becomes
  `Error::Transport` (so the resolver fails over); a truncated answer still
  falls back to TCP with the original query.
- `dns_lattice::cache::CacheConfig` and `ResolverBuilder::cache` configure
  the resolver's answer cache: `max_bytes` (the memory bound; `0` disables
  the store), `shards`, `positive_ttl`, `negative_ttl` (inclusive TTL clamps,
  in whole seconds), and `negative_ttl_without_soa` (`None` stores no
  negative answer that lacks an SOA, the strict reading of RFC 2308).
  `CacheConfig::disabled()` keeps no answers. The defaults reproduce the
  behaviour listed under Changed.
- `CacheConfig::coalesce` turns in-flight query coalescing on or off (on by
  default; see Changed).
- `observability::CacheEvent` (a `#[non_exhaustive]` enum) and the defaulted
  `ObservabilitySink::record_cache` method deliver cache signals outside the
  ordered `ObserveEvent` stream, so existing sinks compile and behave as
  before. The first event is `CacheEvent::Coalesced`, emitted for a query
  that joined another query's upstream call.
- `Resolver::clear_cache`, `Resolver::purge` and `Resolver::purge_subtree`
  flush the answer cache and return the number of entries removed. `purge`
  removes one name (every upstream group, class and query shape; one record
  type, or all with `None`); `purge_subtree` removes a zone and everything
  below it, matching whole labels only. A flush also stops queries already
  waiting on an upstream call from storing their answer (they are still
  answered), so an answer fetched before a flush never outlives it.
- `Resolver::cache_stats` returns a `dns_lattice::cache::CacheStats`
  snapshot: `entries`, `bytes` (an estimate), `capacity_bytes`, `hits`,
  `misses`, `coalesced`, `inserts`, `evictions`, `expirations` and
  `oversized_rejected` (and `refreshes`, see below). The counters are
  monotonic and survive a flush. `hits` counts queries answered from the
  store at their first lookup; a leader that missed and then found an
  answer another query had just stored counts as a miss, so under
  concurrency `hits` can be slightly below the number of queries the store
  served.
- Opt-in cache prefetch: `dns_lattice::cache::Prefetch` (`new`,
  `threshold_percent`, `min_hits`), `CacheConfig::prefetch`,
  `CacheStats::refreshes` and the events `CacheEvent::RefreshStarted` and
  `CacheEvent::RefreshCompleted` (added to the `#[non_exhaustive]`
  `CacheEvent`). A fresh hit on an entry with at least `min_hits` (default
  2) hits and at most `threshold_percent` (default 10, clamped to 1 to 50)
  of its lifetime left starts one background refresh on the current Tokio
  runtime. The refresh queries the hit's own upstream group without running
  the route hook again, joins the in-flight registry like a miss (so it never
  duplicates an upstream call and a query arriving meanwhile shares its
  result), replaces the entry when the answer is cacheable, and emits cache
  events but no `ObserveEvent`. Each stored entry is refreshed at most once,
  at most 256 refreshes run at a time, a hit outside a Tokio runtime starts
  none, and dropping the `Resolver` aborts the running refreshes. It is off
  by default: without it the resolver still spawns no tasks.
- Opt-in serve-stale (RFC 8767): `dns_lattice::cache::ServeStale` (`new`,
  `max_stale`, `reply_ttl`, `failure_recheck`, `client_timeout`),
  `CacheConfig::serve_stale`, `CacheStats::stale_hits` and
  `CacheEvent::StaleServed`. An expired answer is kept for `max_stale`
  (default one day, at most seven) after its TTL. A query that finds one
  still asks the upstream first; if the resolution fails (every backend
  failed, or `SERVFAIL`/`REFUSED`) it gets the expired answer with every
  record TTL set to `reply_ttl` (default 30 s) and, for a query with an EDNS
  OPT record, Extended DNS Error 3 (Stale Answer, RFC 8914). A failed
  refresh starts a `failure_recheck` window (default 30 s) in which queries
  are answered stale without an upstream call, and queries arriving during a
  refresh share it, so a dead upstream sees at most one call per stale name.
  Only a `NOERROR` or `NXDOMAIN` answer replaces a stored one. With
  `client_timeout` the caller is answered stale once the timeout passes
  while the refresh continues in a background task that stores its answer
  (this needs coalescing and a Tokio runtime, spawns a task bound to the
  `Resolver`, and reports `CacheEvent::RefreshStarted`/`RefreshCompleted`).
  It is off by default; expired answers are then dropped as before.
- Opt-in failure caching (RFC 9520): `dns_lattice::cache::FailureCache`
  (`new`, `initial`, `max`), `CacheConfig::failure_cache`,
  `CacheStats::failure_hits` and `CacheEvent::FailureServed`. A failed
  resolution (an error, or a `SERVFAIL`/`REFUSED` answer) is remembered per
  cache identity for `initial` (default 1 s, clamped to 1 to 300 s), doubling
  per further consecutive failure up to `max` (default 30 s); queries in
  that time get the same error or answer, with their own id, without an
  upstream call. A success clears the backoff, a flush drops it, and a
  stale answer, when serve-stale holds one, takes precedence. It is off by
  default; failures are then never stored. The entries count against the
  cache's byte bound.
- `upstream::PoolConfig` and `upstream::PoolStats` describe upstream
  connection reuse and report its counters. `PoolConfig` holds the policy:
  `max_connections` (default 4, clamped to 1..=16), `max_in_flight` queries
  per connection (default 64, clamped to 1..=256), `idle_timeout` (default
  20 s, at least 1 s) and `max_lifetime` (default 10 minutes, `None` for
  unlimited, otherwise at least 1 s); `PoolConfig::disabled` switches reuse
  off. `PoolStats` is a snapshot of the connection, query, retry, queueing
  and unsolicited-frame counters. The pool core behind them bounds admission
  to `max_connections x max_in_flight` queries in arrival order, shares one
  connection attempt between waiting callers, and ends idle and over-age
  connections.
- `TcpBackend::with_pool`, `DotBackend::with_pool` and the matching
  `pool_stats` snapshot accessors choose the connection-reuse policy of a
  backend and read its counters. `PoolConfig::disabled()` restores the
  earlier behaviour of one connection per query.
- `DohBackend::with_pool` and `DohBackend::pool_stats` choose the
  connection-reuse policy of a DNS-over-HTTPS backend and read its counters.
  The connection counters are exact; `closed_idle`, `closed_error` and
  `unsolicited` stay 0 (hyper does not report why it closed a connection) and
  `closed_lifetime` counts connections that closed after the backend replaced
  its client at `max_lifetime`.
- `DoqBackend::with_pool` and `DoqBackend::pool_stats` choose the
  connection-reuse policy of a DNS-over-QUIC backend and read its counters
  (`unsolicited` is always 0, because a QUIC stream carries only the answer to
  its own query).
- `Doh3Backend::with_pool` and `Doh3Backend::pool_stats` choose the
  connection-reuse policy of a DNS-over-HTTPS-over-HTTP/3 backend and read
  its counters (`unsolicited` is always 0, because a request stream carries
  only the answer to its own request).
- `observability::PoolEvent`, `observability::PoolCloseReason` (both
  `#[non_exhaustive]`), the defaulted `ObservabilitySink::record_upstream_pool`
  method and `PoolConfig::observability_sink` report the lifecycle of pooled
  upstream connections. A backend has no handle to the resolver's sink, so
  the sink is attached to the backend's `PoolConfig`. `ConnectionOpened`,
  `ConnectionClosed` (with a reason: idle, lifetime, peer closed, error,
  shutdown, or other when the transport does not say) and `QueryRetried`
  carry the transport (`"tcp"`, `"dot"`, `"doh"`, `"doh3"`, `"doq"`) and the
  upstream address; there is no event per query and no error text. The sink
  is called outside every pool lock and a panic in it is ignored. Existing
  sinks compile and behave as before, and a backend with
  `PoolConfig::disabled()` emits nothing. The DoH backend cannot tell an idle
  close from a close by the server, so it reports a connection its HTTP
  client closed, other than at rotation or shutdown, as `Other`.

### Changed

- Raised the workspace and resolver benchmark MSRV to Rust 1.100.
- `Doh3Backend` now keeps a bounded pool of persistent HTTP/3 connections on
  one shared UDP socket and sends each query as its own request, multiplexed
  with the others, instead of binding a socket and handshaking a connection
  for every query. The pool defaults are those of the other backends (up to 4
  connections, 64 requests in flight on each, 20 s idle timeout, 10 minute
  lifetime). One `timeout` covers waiting for capacity, connecting, the
  request and a retry. A query that fails because a connection that had
  already answered a query was closed is sent once more on a new connection
  (only for opcode QUERY and only while time is left); timeouts, TLS errors,
  undecodable answers, status errors, a reset of a single request stream and
  failures on a fresh connection are never retried. A request that times out
  or whose caller goes away is cancelled on the wire (the stream is reset
  with `H3_REQUEST_CANCELLED` while its answer is not yet being read; once the
  response is being awaited, the underlying h3 library can only stop the
  stream with code 0). Consequences to plan for: the backend keeps a UDP
  socket and Tokio tasks while alive and belongs to one Tokio runtime (use
  `PoolConfig::disabled()` for a backend shared across short-lived runtimes),
  and dropping it closes its connections. `PoolConfig::disabled()` restores
  the 1.1 behaviour of a new socket and connection per query. The `quic`
  client module is now compiled with either `doq` or `doh`.

- `DoqBackend` now keeps a bounded pool of QUIC connections on one shared UDP
  socket and opens one bidirectional stream per query (RFC 9250 section
  4.2), instead of binding a socket and handshaking a connection for every
  query. By default it uses up to 4 connections with 64 concurrent streams
  each (keep `max_in_flight` below the server's own stream limit, commonly
  100; a query that finds the limit reached waits for a stream and ends with
  `Error::Timeout` at its deadline). Idle connections close after the idle
  timeout and every connection is replaced after `max_lifetime`; a replaced
  connection finishes its streams first. Liveness is checked before a
  connection is used. A connection that resets or stops one query's stream
  fails only that query. Dropping the `resolve` future resets the stream
  with `DOQ_REQUEST_CANCELLED` and leaves the connection in use. A new
  connection resumes the TLS session through the shared `ClientConfig`;
  0-RTT stays off. A query whose reused connection was closed is sent once
  more on a fresh connection (only for opcode QUERY and only while its time
  budget lasts); timeouts, TLS errors, answers that do not match the question
  and undecodable answers are never retried. Consequences to plan for: the
  backend keeps a UDP socket and Tokio tasks while alive and belongs to one
  Tokio runtime (use `PoolConfig::disabled()` for a backend shared across
  short-lived runtimes), dropping it closes its connections, and an upstream
  sees one connection carrying the queries of many clients.
  `PoolConfig::disabled()` restores the 1.1 behaviour of an endpoint and a
  connection per query. The time budget of one call is not longer than
  before: connect timeout plus two read timeouts.

- `DohBackend` (HTTP/1.1 and HTTP/2) now keeps one HTTP client per backend
  instead of building one per query. Over HTTP/2 all queries are multiplexed
  over a single connection; over HTTP/1.1 each in-flight query uses its own
  idle or new connection, up to `max_connections x max_in_flight` at once.
  Admission to that bound is in arrival order. Idle connections close after
  `idle_timeout`, and the client is replaced after `max_lifetime` (the old one
  finishes its in-flight queries). HTTP/2 connections send keep-alive pings.
  The TLS configuration, server name and ALPN are fixed at construction, so
  backends never share connections. One call has a single `timeout` covering
  the wait for capacity, the request, the body and a retry, which is not
  longer than before. Pooled sockets have `TCP_NODELAY` set (without it a
  single HTTP/2 connection stalled small frames behind Nagle's algorithm and
  ran at half the throughput with ~40 ms tail latency). While a client has no
  connection (first query, after idle close, after `max_lifetime`), one call
  starts the connection and calls arriving meanwhile wait until that call's
  response headers arrive, bounded by their own `timeout`. A query whose reused connection fails before the
  answer is sent once more (only for opcode QUERY and only while time is left);
  timeouts, TLS errors, HTTP status errors and undecodable answers are never
  retried. Consequences to plan for: the backend keeps sockets and Tokio tasks
  while alive and belongs to one Tokio runtime (use `PoolConfig::disabled()`
  for a backend shared across short-lived runtimes), and dropping it closes
  its connections. `PoolConfig::disabled()` restores the 1.1 behaviour of a
  new client and connection per query.
- `dns-lattice` with the `doh` feature depends directly on `tower-service`
  (already part of the dependency tree through hyper-util).
- `TcpBackend` and `DotBackend` now reuse connections by default and pipeline
  queries (RFC 7766 section 6.2.1.1, RFC 7858 section 3.3). Each backend
  owns a small pool (by default up to 4 connections with 64 queries in
  flight each) with one reader task and one writer task per connection; idle
  connections close after 20 s and every connection is replaced after 10
  minutes. The caller's message id is replaced by a per-connection id on the
  wire and restored on the answer. A DoT reconnect still resumes the TLS
  session through the shared `ClientConfig`. Consequences to plan for:
  - a backend now spawns Tokio tasks and holds sockets while it is alive, so
    it must be used from one Tokio runtime (use `PoolConfig::disabled()` for a
    backend shared across short-lived runtimes), and dropping it closes its
    connections;
  - an upstream sees one connection carrying the queries of many clients;
  - a query that fails because a reused connection was closed is sent once
    more on a fresh connection (only for opcode QUERY and only while its
    time budget lasts); timeouts, TLS and validation errors are never
    retried;
  - the error classes are unchanged, with one exception: a reply whose
    message id matches no pending query is an unsolicited frame, which is
    dropped, so such a query ends with `Error::Timeout` instead of
    `Error::Transport`. A connection that receives more than 16 unsolicited
    frames in a row, not counting frames answering queries that were
    cancelled or timed out, is closed;
  - a reply that cannot be decoded closes the connection: the query it
    answered fails with the decode error, and the other queries pending on
    the connection fail with a transport error (and are retried like any
    query on a closed connection);
  - the time budget of one call is not longer than before: connect timeout
    plus two read timeouts for TCP, plus three for DoT.
  `UdpBackend` is unchanged, and its fallback to TCP after a truncated answer
  still uses one connection per query.

- Raised the minimum supported Rust version (MSRV) from 1.93 to 1.99 for
  every crate and the benchmark harness. No public API change.
- Resolver query coalescing, default behaviour: concurrent cache misses for
  the same cache identity now share one upstream query instead of sending
  one each. The first query leads; the others wait for its result and are
  answered from it (their own message id, question and RD bit, AA cleared),
  or receive its error, including for answers that are not cacheable such as
  `SERVFAIL`. A waiting query emits no `UpstreamAttempt` or
  `UpstreamOutcome` event, only `CacheMiss`, `CacheEvent::Coalesced` and the
  terminal event. If the leading `resolve` future is dropped, a waiting
  query takes over and queries the upstream itself; nothing is spawned, so
  this works on any executor. A leader stores its answer before handing it
  over, and does not store an answer fetched before the cache was
  invalidated. Without a store (`CacheConfig::disabled()`) queries are
  still coalesced; `CacheConfig::coalesce(false)` restores one upstream
  query per miss.
- A query carrying an EDNS Client Subnet option, or any EDNS option other
  than NSID, COOKIE, TCP keepalive and Padding, now bypasses the cache and
  coalescing: it goes to the upstream group, is reported as a cache miss and
  its answer is not stored, so a client-specific answer is never shared.
  Previously such a query was answered from, and stored in, the cache.
- The `tokio` dependency gains its `sync` feature (already part of tokio, no
  new crate).

- Resolver cache memory, default behaviour (no public API change beyond the
  Added entry above):
  - the cache is bounded to about 16 MiB (an estimate of the heap its
    entries occupy, not an allocator-exact figure). It used to be unbounded,
    and expired entries stayed in memory until the same question was asked
    again. The limit is enforced on every insert by evicting entries one at
    a time, expired ones first and then entries that were never reused
    (S3-FIFO); the cache is never flushed as a whole;
  - an answer larger than an eighth of one shard's share of the bound is
    returned but no longer stored;
  - the cache is split into shards with one lock each, replacing the single
    lock around one map; the shard count defaults to four per available
    core (at most 64), reduced so a shard keeps at least 256 KiB;
  - the cache key is hashed with a per-resolver random key and compared in
    full on every hit.

- Inbound server EDNS(0), default behaviour:
  - a UDP answer to a client that sends an OPT record may now be up to
    min(the client's advertised payload size raised to 512, 1232 bytes)
    long; it used to be truncated above 512 bytes. A client without an OPT
    record still gets at most 512 bytes;
  - every answer to a query with an OPT record carries exactly one OPT
    record, on every transport: cache hits, Fake IP answers, `SERVFAIL`
    answers and truncated (`TC=1`) UDP answers included. It advertises the
    server's payload size, version 0 and the query's DO bit; an upstream
    OPT record's options and DO bit are kept. An answer to a query without
    an OPT record never carries one;
  - a query with more than one OPT record, or an OPT record that does not
    parse, gets a local `FORMERR` carrying one bare server OPT record
    (server payload size, version 0, DO clear, no options; RFC 6891 §7);
    a query with an EDNS version above 0 gets a local `BADVERS` (extended
    RCODE 1). Neither reaches the resolver.
- Resolver EDNS(0), default behaviour (no public API change):
  - the query's DO bit is part of the cache identity, so a DNSSEC-aware and
    a plain client no longer share an entry;
  - a cached answer is stored without its OPT record, so a hit never
    replays the first client's OPT record or options. A hit for a query
    with an OPT record gets a fresh one (1232 bytes, version 0, the query's
    DO bit, no options); a hit for a query without one gets none;
  - a fresh upstream answer or a Fake IP answer has its OPT record removed
    when the query had none, and gets the fresh OPT record above when the
    query had one but the answer did not.
- Resolver cache, default behaviour (no public API change):
  - a stored record TTL is clamped to at most 86 400 s in a positive answer
    and 3 600 s in a negative one; neither was capped before;
  - a positive entry lives for the minimum TTL over every record in the
    answer, authority and additional sections, not the answer section only;
  - a negative answer without an SOA is still cached for 60 s, but no
    longer than any other record it carries;
  - a cache hit echoes the current query's RD bit and returns AA=0; it
    used to replay the first client's header flags. Record order in every
    section is kept as received;
  - the query's RD bit is part of the cache identity;
  - a query with more or fewer than one question, or an opcode other than
    QUERY, bypasses the cache: it goes to the upstream group (reported as a
    cache miss) and its answer is not stored.

### Fixed

- An undecodable upstream answer over TCP, DoT, DoH (including HTTP/3), or
  DoQ is now reported as `Error::Transport` instead of a DNS parse error,
  allowing the resolver to try the next backend. A malformed answer matched
  to a waiting query is not retried locally, including on pooled DoQ when the
  connection also closes; previously DoQ could retry in that case. A pooled
  TCP/DoT frame without a full ID still closes the connection, with the usual
  connection-level retry for waiters. Other pool retry rules and inbound
  parsing are unchanged. Direct callers of affected backends now receive a
  different error variant.
- A cache hit replayed the TTLs the upstream sent, however long the answer
  had been cached. Every record TTL now counts down by the whole seconds
  elapsed since the answer was stored, and stays at least 1 while the entry
  is fresh. The EDNS OPT pseudo-record is never counted down or clamped,
  because its TTL field holds the extended RCODE, version and flags.
- The negative-cache TTL was the SOA `MINIMUM` field alone. It is now
  min(SOA TTL, SOA `MINIMUM`) as RFC 2308 §5 requires, and the served SOA's
  TTL is rewritten to that value and counts down.
- A `SERVFAIL`, `REFUSED` or other error response that carried records was
  cached as a positive answer, and truncated (`TC=1`) answers were cached.
  Only `NOERROR` answers with records, `NXDOMAIN` and `NODATA` answers with
  opcode QUERY, `TC=0` and an EDNS extended RCODE of 0 are cached now; an
  answer whose OPT record does not parse is not cached.
- An answer with a TTL of 0 was inserted into the cache although it could
  never be served, so unique zero-TTL names grew the cache. Such answers are
  no longer stored, and an expired entry is removed when a lookup finds it.
- A cache hit cloned the whole stored answer while holding the cache lock.
  The lock now covers only a reference-count increment; the response is
  built after it is released.

## [1.1.3] - 2026-10-02

### Changed

- Compacted the crate READMEs for crates.io: short sections without
  tables that link to the repository README and ARCHITECTURE. The root
  README installation snippets now name `1.1.3`. No code change.

### Fixed

- The UDP upstream backend received into a 512-byte buffer, although it
  forwards a client's query unchanged, including an EDNS0 OPT record that
  advertises a larger payload. An upstream answer over 512 bytes was cut
  off: on Linux and macOS it then failed to decode and the client got
  `SERVFAIL`; on Windows the receive failed and the resolver moved to the
  next upstream. The backend now receives any UDP DNS payload up to 65535
  bytes. A response with `TC=1` still falls back to TCP as before. No public
  API change.
- The DoQ backend sent the caller's message id, although RFC 9250 requires
  id 0 on the wire; it now sends id 0. The DoH and DoQ backends now return
  the response with the caller's query id, so a forwarded answer from a
  server that replies with id 0 reaches the client with its own id. No
  public API change.

### Security

- Every upstream backend (UDP, TCP, DoT, DoH, DoH3, DoQ) now checks that a
  response answers its query before returning it: `QR` must be set and the
  question section must match (name compared case-insensitively, plus type
  and class). UDP, TCP, and DoT also require the message id to match; DoH
  and DoQ skip the id check because RFC 8484 and RFC 9250 use id 0.
  Previously a response for a different question, a reflected query, or on
  UDP a spoofed datagram with any id could be returned to the client and
  cached. The UDP backend now drops a mismatching or undecodable datagram
  (previously an undecodable one ended the query with `SERVFAIL`) and keeps
  waiting until its timeout; the stream transports report a mismatch as
  `Error::Transport`, so the resolver fails over to the next backend. No
  public API change.

## [1.1.2] - 2026-10-01

### Changed

- Restyled the root and crate READMEs (English and Russian): centered
  header with badges and navigation, grouped key features, a transport and
  platform support matrix, installation per feature, quick start and new
  examples (split DNS with failover, DoT upstream, Fake IP, observability,
  graceful shutdown), performance design notes, a comparison section, API
  overview, and collapsible troubleshooting. All existing technical
  content is kept, and the crate READMEs use absolute links for crates.io.
  Installation snippets now name `1.1.2`. No code change.

## [1.1.1] - 2026-09-30

### Changed

- Raised every workspace dependency requirement to its latest release
  (`async-trait` 0.1.92, `tokio` 1.53.1, `rustls` 0.23.45,
  `rustls-pki-types` 1.15.1, `tokio-rustls` 0.26.6, `webpki-roots` 1.0.9,
  `hyper` 1.11.1, `hyper-util` 0.1.21, `hyper-rustls` 0.27.10, `http`
  1.5.0, `http-body-util` 0.1.5, `bytes` 1.12.1, `base64` 0.23.1, `quinn`
  0.11.12, `rcgen` 0.14.10; `h3` 0.0.8 and `h3-quinn` 0.0.10 were already
  current), matching the versions used across the Lattice ecosystem. No
  public API change; the MSRV stays 1.93.
- Updated the installation snippets in `README.md`/`README.ru.md` and the
  `dns-lattice` crate README to `dns-lattice = "1.1.1"` and
  `tokio = "1.53.1"`.

## [1.1.0] - 2026-09-18

### Changed

- Documentation-only release, no source or public API change. Reconciled
  every published doc (`README.md`/`README.ru.md`, `ARCHITECTURE.md`/`.ru.md`,
  `ROADMAP.md`/`.ru.md`, `SECURITY.md`, `SUPPORT.md`, `CONTRIBUTING.md`,
  `index.md`, all three crate READMEs) that still read as pre-1.0.0 after the
  `1.0.0` release: stale `dns-lattice = "0.6"` installation snippets, crate
  `## Status` sections still describing stage 1.0 as upcoming, a
  `README.md`/`README.ru.md` capability-status row still marked "⏳ Stage
  1.0" for the now-shipped SemVer guarantee, and present-tense "Stage 0.6
  validates/adds ..." phrasing that read as ongoing work rather than a
  completed, historical stage. Also generalized every hardcoded "1.0.0 is
  published" status banner to reference the stable `1.x` line instead of a
  single patch version, so this class of edit does not recur on every future
  release.

## [1.0.0] - 2026-09-18

### Added

- First stable release of `dns-lattice`, `dns-lattice-core`, and
  `dns-lattice-model` on crates.io. The public API is frozen; within the
  `1.x` line, additive changes ship as minor releases, compatible fixes as
  patch releases, and a breaking change requires an explicit major version
  bump.
- Stage 1.0 public-API freeze audit: documented every previously-undocumented
  public item (`dns_lattice::observability::ObserveEvent` variant fields) and
  added `#![warn(missing_docs)]` to `dns-lattice`, `dns-lattice-core`, and
  `dns-lattice-model` so full rustdoc coverage is enforced going forward. No
  public API shape changed from `0.6.0`.
- Verified `cargo package` contents and a strict, warnings-denied `cargo doc`
  build across the full feature matrix (`no-default-features`, `dot`, `doh`,
  `doq`, `all-features`) ahead of publication.

## [0.6.0] - 2026-08-15

- Completed stage 0.6 hardening and platform validation. Linux, Windows, and
  macOS now run the workspace checks plus a facade feature matrix covering
  `no-default-features`, `dot`, `doh`, `doq`, and `all-features`; each
  supported feature selection also passes rustdoc with warnings denied.
- Added deterministic property-style regression coverage for DNS message
  parsing and compression bounds, domain-matcher precedence, resolver cache
  identity, and Fake IP TTL/expiry/LRU eviction invariants.
- Added the opt-in `observability::ObservabilitySink` boundary with immutable,
  bounded query/cache/Fake IP/route-hook/upstream/timeout/terminal events.
  Sink output is non-authoritative, callbacks run without resolver locks,
  callback panics are isolated, and sinks receive no resolver/backend handles
  or authority to alter routing, caching, retries, or answers.
- Hardened packaging and release validation: CI lists every workspace package
  archive and runs the hermetic GitHub-release automation regression alongside
  the strict feature/rustdoc matrix. These validation jobs do not publish
  crates or contact external release services.
- Reconciled public documentation, crate-local README files, security/support
  policy, contribution guidance, architecture/status summaries, and EN/RU
  roadmap state so stage 0.6 is recorded as complete. Stage 1.0 is now the
  next development milestone and will freeze/audit the public API before the
  first stable release.

## [0.5.0] - 2026-08-14

- Added `dns_lattice::hooks`: `RouteHook` receives the first DNS question and
  the tentative static upstream group, then either selects one existing group
  with `Use` or preserves it with `Abstain`. `ResolverBuilder::route_hook`
  stores one optional hook. Fake IP local answers remain terminal before the
  hook; ordinary answers are cached with the effective upstream group as part
  of their cache identity, preventing cross-route cache reuse. Hook failures,
  unknown/empty selected groups, and cancellation follow the resolver error
  boundary without static fallback or cache insertion. Hooks own timeout,
  retry, and cancellation cleanup and must not re-enter the same resolver.
- Removed flat root facade aliases in favor of canonical domain modules:
  `core`, `model`, `engine`, `fakeip`, `hooks`, `server`, and `upstream`.

## [0.4.0] - 2026-08-14

- New public `dns_lattice::fakeip` module: `FakeIpPool` configures inclusive
  IPv4 and/or IPv6 ranges, deterministically allocates or reuses one
  synthetic address per DNS name, and reverse-resolves active mappings.
  Each family uses a family-salted FNV-1a candidate, circular probing, and
  independent LRU eviction when full. `FakeIpPolicy` and
  `ResolverBuilder::fake_ip` explicitly enable local synthesis: matching IN
  A/AAAA queries receive synthetic records and canonical in-range IN PTR
  queries receive the live name or NXDOMAIN. Local answers bypass ordinary
  cache/upstream resolution and use no more than the mapping's remaining
  lifetime as their DNS TTL. Mappings have a required whole-second TTL and
  callers may snapshot live mappings (including remaining lifetime and LRU
  order) and restore them as process-local in-memory state; serialization and
  durable persistence are not part of the crate.
- New typed `dns_lattice_core::Error` variants for invalid/unconfigured Fake
  IP pool configuration, invalid snapshots, allocation in a disabled family,
  and Fake IP lifetimes that cannot be represented safely in a DNS TTL
  (`FakeIpTtlOutOfRange`).

## [0.3.0] - 2026-08-13

- The default-off `doh` feature now enables ALPN-negotiated HTTP/1.1 and
  HTTP/2 over TCP/TLS 1.2 or 1.3 for both `DohBackend` and
  `ServerBuilder::doh_addr`. GET and POST are covered end-to-end on both
  HTTP versions; a dual-protocol inbound deployment supplies `h2` and
  `http/1.1` in its `rustls::ServerConfig`.
- `Doh3Backend`/`Doh3BackendConfig` and `ServerBuilder::doh3_addr` add
  RFC 9114 HTTP/3 over QUIC/UDP with ALPN `h3`. HTTP/3 uses TLS 1.3 as
  required by QUIC; existing TCP HTTP/1.1/HTTP/2 DoH APIs remain available
  for TLS 1.2 legacy compatibility. HTTP/3 now preserves the public error
  boundary for QUIC TLS alerts (`Error::Tls`), HTTP/3/transport failures
  (`Error::Transport`), and expired request bounds (`Error::Timeout`).

- DoT now classifies an underlying TCP connection close before a TLS session
  exists as `Error::Transport`; only errors reported by `rustls` during TLS
  negotiation or certificate verification are `Error::Tls`. The upstream
  TCP, DoT, and DoH transport-failure tests now use a controlled loopback
  peer-close fixture instead of relying on platform-specific behavior of a
  TCP connection to a UDP-bound port.

- Stage 0.3 Track A (upstream transport, part 1): new public, async
  `dns_lattice::upstream` module — `UpstreamBackend` trait (replacing
  stage 0.2's crate-private, synchronous `engine::UpstreamBackend`) plus
  baseline `UdpBackend`/`TcpBackend` implementations over
  `tokio`. No EDNS0/OPT support yet; `UdpBackend` falls back to a TCP query
  when a response's `TC` bit is set.
- **Breaking:** `Resolver::resolve` is now `async fn` and must be called
  from inside a `tokio` runtime; `ResolverBuilder::backend` now stores an
  ordered list of backends per upstream group (only the first is used this
  stage — later tracks add failover across the rest).
- New `dns_lattice_core::Error` variants: `Timeout` and `Transport(String)`,
  produced by the new UDP/TCP backends.
- Stage 0.3 Track B (upstream transport, part 2): two new default-off Cargo
  features on `dns-lattice`, `dot` and `doh`. `dot` adds `DotBackend`/
  `DotBackendConfig` (DNS-over-TLS, RFC 7858) over `rustls`/`tokio-rustls`;
  `doh` adds `DohBackend`/`DohBackendConfig`/`DohMethod` (DNS-over-HTTPS,
  RFC 8484, GET and POST wire formats) over `hyper`/`hyper-rustls`. Both
  are independent and additive to the baseline UDP/TCP build, which keeps
  zero TLS/HTTP dependency weight unless explicitly opted into. New
  `dns_lattice_core::Error::Tls(String)` variant for TLS handshake/
  certificate/hostname-verification failures, distinct from `Transport`.
- Stage 0.3 Track C (upstream transport, part 3): new default-off `doq`
  Cargo feature on `dns-lattice` adding `DoqBackend`/`DoqBackendConfig`
  (DNS-over-QUIC, RFC 9250) over `quinn` (TLS 1.3 embedded in QUIC via
  `rustls`, sharing the workspace's `aws-lc-rs` crypto provider with
  `dot`/`doh`). Independent of `dot`/`doh`; opens a fresh QUIC connection
  per query in this stage (no pooling/reuse), one bidirectional stream per
  query, no 0-RTT. No new `dns_lattice_core::Error` variant — reuses
  `Tls`/`Transport` on the same boundary as `dot`/`doh`.
- Stage 0.3 Track D (fallback/failover across upstreams within a group):
  `Resolver::resolve` now tries every backend registered for a matched
  upstream group in registration order instead of only the first — a
  backend failing with `Error::Timeout`, `Error::Transport`, or
  `Error::Tls` falls over to the next backend in the group; the first
  success is cached and returned as before. Once every backend in a group
  has failed, the last attempted backend's error is propagated as-is (no
  new `Error` variant, no synthesized answer, not cached) — this is a
  purely internal behavioral change, `Resolver::resolve`'s signature is
  unchanged.
- Stage 0.3 Track E (inbound server listener, UDP/TCP baseline): new public
  `dns_lattice::server` module — `Server`/`ServerBuilder`, an embeddable
  DNS server engine built on `engine::Resolver`. `ServerBuilder::new` takes
  a shared `Arc<Resolver>`; `udp_addr`/`tcp_addr` configure one or more
  listen addresses; `bind` performs the actual socket binds; `serve`/
  `serve_until` run the UDP receive loop and TCP accept loop concurrently
  (one `tokio` task per datagram, one per TCP connection looping over
  multiple length-prefixed queries per RFC 1035 §4.2.2) until dropped or a
  caller-supplied shutdown future resolves. Oversized UDP answers are
  truncated with `TC=1` set at the existing 512-byte RFC 1035 §4.2.1
  boundary; a `Resolver::resolve` error is answered with a synthesized
  `Rcode::ServFail` response rather than dropped or left to crash the
  listener, while an inbound message that fails to decode at all is
  dropped (no reliable id/question to answer with). Binding a privileged
  port stays the composing application's responsibility, not this crate's.
  Internally, `upstream::framed_query` is now implemented in terms of two
  new crate-private `read_framed`/`write_framed` halves, shared unchanged
  by both `upstream` (client role) and `server` (listener role) — no
  public API change to `upstream`. This is the first slice fulfilling the
  "embeddable DNS server engine" goal named in the architecture doc;
  DoT/DoH/DoQ inbound listeners are deferred to follow-up work behind the
  same `dot`/`doh`/`doq` Cargo features their `upstream` counterparts use.
- Stage 0.3 Track E (inbound server listener, DoT): new
  `ServerBuilder::dot_addr(SocketAddr, Arc<rustls::ServerConfig>)` method,
  behind the existing default-off `dot` Cargo feature, additive to the
  UDP/TCP baseline. Binds a TCP listener, TLS-accepts each connection via
  `tokio_rustls::TlsAcceptor` (caller-supplied `rustls::ServerConfig` — this
  crate does not source certificate material), then reuses the same
  length-prefixed read/write loop the baseline TCP listener uses once the
  handshake completes, so a DoT connection can carry multiple back-to-back
  queries exactly like plain TCP; a TLS handshake failure ends that
  connection without a response, matching the existing undecodable-message
  policy. `Resolver::resolve` errors are still answered with a synthesized
  `Rcode::ServFail`, unchanged from the baseline. No existing `ServerBuilder`/
  `Server` public method signature changes.
- Stage 0.3 Track E (inbound server listener, DoQ): new
  `ServerBuilder::doq_addr(SocketAddr, quinn::ServerConfig)` method, behind
  the existing default-off `doq` Cargo feature, additive to the UDP/TCP/DoT
  listeners. Builds a `quinn::Endpoint` in server mode (ALPN `doq`, RFC
  9250), accepts one fresh bidirectional QUIC stream per query, and reuses
  the same `read_framed`/`write_framed` framing helpers `upstream`'s
  `DoqBackend` already uses on the client side. `Resolver::resolve` errors
  are still answered with a synthesized `Rcode::ServFail`, unchanged from
  the baseline. No existing `ServerBuilder`/`Server` public method
  signature changes.
- Stage 0.3 Track E (inbound server listener, DoH) — the final Track E
  slice, completing Stage 0.3: new `ServerBuilder::doh_addr(SocketAddr,
  Arc<rustls::ServerConfig>, DohListenerConfig)` method and new public
  `DohListenerConfig` type (RFC 8484 request path, defaulting to
  `/dns-query`), behind the existing default-off `doh` Cargo feature,
  additive to the UDP/TCP/DoT/DoQ listeners. Binds a TCP listener,
  TLS-accepts each connection identically to `dot_addr`, then serves
  ALPN-negotiated HTTP/1.1 or HTTP/2 via `hyper_util::server::conn::auto::Builder`, parsing RFC 8484
  GET (`?dns=` base64url query parameter) and POST (`application/
  dns-message` body) requests. A path mismatch responds HTTP 404; an
  unsupported method or a request whose bytes cannot be extracted/decoded
  responds HTTP 400 before `Message::decode` is ever reached; everything
  that decodes responds HTTP 200 with an `application/dns-message` body,
  with `Resolver::resolve` errors still answered as a synthesized
  `Rcode::ServFail` inside that body (not an HTTP error status), matching
  every other transport's error policy adapted to HTTP's request/response
  model. `dns-lattice`'s `doh` Cargo feature now additionally requests
  `hyper`'s `server` feature and `hyper-util`'s `server`/`server-auto`
  features on its existing dependencies (no new crate). No existing
  `ServerBuilder`/`Server` public method signature changes. This closes out
  Track E and Stage 0.3 in full — every planned UDP/TCP/DoT/DoH/DoQ
  upstream backend and inbound listener for this stage has now landed.

## [0.2.0] - 2026-08-02

- Stage 0.2 (resolver engine and static split DNS): `dns-lattice`'s new
  `engine` module (`Resolver`, `ResolverBuilder`) — in-process
  construct/resolve, static split-DNS routing via `SplitDnsPolicy`, a new
  `dns_lattice_core::Error::NoRoute` variant for unroutable queries, and an
  in-memory TTL-respecting answer cache including RFC 2308 negative
  caching. No real network transport yet.

## [0.1.0] - 2026-08-02

- Repository bootstrap: workflow, policies, and packaging scaffolding.
- Stage 0.1 (core model): `dns-lattice-core` (shared `Error`/`Result`) and
  `dns-lattice-model` (DNS message, zone/domain matcher, split-DNS policy
  types) crates, with `dns-lattice` as the facade crate re-exporting them.
