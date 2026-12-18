# DNS Lattice architecture

Status: implemented through stage 1.0. The code, tests, cross-platform feature
matrix, observability boundary, package validation, release automation, and
the public-API freeze audit are all complete. `dns-lattice`,
`dns-lattice-core`, and `dns-lattice-model` are published on crates.io as
stable `1.x` releases (see `CHANGELOG.md` for the current version); the
public API follows ordinary SemVer within the `1.x` line.

This document describes the architecture at the stable `1.x` release
boundary established by `1.0.0`. Update it whenever a future minor/major
release changes a public contract.

## Scope and role in the Lattice ecosystem

DNS Lattice is an **embeddable DNS server and resolver engine**. It is the DNS
protocol/control-plane component of the Lattice networking family: an
application embeds it to parse and serve DNS, route queries, cache answers,
use encrypted DNS transports, synthesize Fake IP addresses, and inject dynamic
route selection without running a separate DNS daemon.

```text
net-lattice      OS networking inspection/configuration (routes, DNS, interfaces)
tunnel-lattice   TUN/TAP tunnel interfaces and related data-plane primitives
dns-lattice      Programmable DNS resolver/server engine        <- this repository
flow-lattice     Policy compiler: rules -> platform-neutral network plans
sdk-lattice      Application-facing composition layer
```

Dependency and responsibility boundaries are deliberate:

- `net-lattice` owns OS-level resolver/DNS configuration. DNS Lattice does not
  modify system DNS settings.
- `tunnel-lattice` owns TUN/TAP devices and packet forwarding. DNS Lattice has
  no direct dependency on it.
- `flow-lattice` may implement DNS Lattice's route-hook contract to influence
  query routing, but DNS Lattice does not compile a user-facing rule language.
- `sdk-lattice` or another host application composes DNS Lattice with sibling
  Lattice components.

## Design goals

- **Embeddable server core.** A host can construct, bind, serve, and shut down
  inbound DNS listeners without wrapping a separate daemon.
- **Resolver and server in one engine.** The same resolver pipeline is usable
  directly in-process or behind inbound UDP/TCP/DoT/DoH/DoQ listeners.
- **Split DNS.** Static policy chooses an upstream group by deterministic
  domain matching.
- **Programmable routing.** One optional caller-owned route hook may select a
  different existing upstream group per ordinary query.
- **Fake IP.** Deterministic, reversible synthetic IPv4/IPv6 allocation with
  TTL, bounded per-family LRU eviction, reverse lookup, and caller-owned
  process-local snapshots.
- **Backend-agnostic transport.** UDP, TCP, DoT, DoH (HTTP/1.1, HTTP/2,
  HTTP/3), and DoQ implement explicit transport boundaries instead of leaking
  transport details into resolver policy.
- **Deterministic cache identity.** Ordinary cached answers are scoped by the
  effective upstream group, so equal DNS questions routed differently cannot
  share an answer accidentally.
- **Non-authoritative observability.** Structured events expose resolver
  transitions without granting a sink authority over routing, cache state,
  retries, or answers.
- **No hidden global state.** Resolver, cache, Fake IP state, hooks,
  observability, server listeners, and upstream backends are owned by values
  constructed by the caller.
- **Cross-platform first.** The supported public surface builds and is tested
  on Linux, Windows, and macOS with the same behavior contract.

## Non-goals

DNS Lattice does not:

- own or mutate OS resolver configuration;
- manage TUN/TAP devices or forward arbitrary packets;
- compile a user/operator rule language;
- provide a standalone CLI/config-file/service-supervision product;
- persist Fake IP state durably or define a snapshot serialization format;
- silently perform OS/network side effects from route hooks or observability
  callbacks.

A host application may build these capabilities around DNS Lattice, but they
remain outside this crate's authority.

## Workspace and module layout

The workspace has three published crates:

```text
dns-lattice-core     Shared Error/Result boundary
dns-lattice-model    DNS wire model, matcher, and split-DNS policy types
dns-lattice          Public facade plus resolver/server implementation
```

`dns-lattice-core` and `dns-lattice-model` deliberately contain no socket or
OS integration. The `dns-lattice` crate is both the recommended public facade
and the home of the runtime engine modules.

Canonical public modules are:

```text
dns_lattice::core           shared Error/Result
dns_lattice::model          DNS message/record/name/matcher/policy types
dns_lattice::engine         Resolver and ResolverBuilder
dns_lattice::upstream       outbound backend trait and transports
dns_lattice::server         inbound listeners and server lifecycle
dns_lattice::fakeip         synthetic address pool/policy/snapshots
dns_lattice::hooks          dynamic route-selection hook contract
dns_lattice::observability  structured resolver event sink contract
```

There are intentionally no flat root aliases for domain types. Applications
should import from the canonical domain module so the API boundary stays
explicit ahead of the 1.0 freeze.

## Ownership and memory discipline

The cache owns canonical key bytes and transfers the existing allocation on
same-key refresh. Lookups and purge encode names into bounded stack buffers;
purge removes matching slots in place. Shared cached answers use `Arc` because
cache eviction and response construction have independent lifetimes. Flight
followers own a reference to the flight, but borrow its immutable published
outcome; raw outcomes need only a single `Box<Message>`, not another shared
owner. A returned DNS message owns its transaction-specific question and
record data. Disabled observability does not construct event payloads.

The wire model compares and hashes case-insensitive names by borrowing labels;
no lowercase heap copies are needed. Decoder section reservations are bounded
by the remaining wire bytes, and expanded names stop at the DNS length limit.
The shared frame encoder appends the DNS message after a two-byte placeholder
and fills the length in place. A pooled connection assigns its wire ID in the
owned frame, transfers it to the writer, and writes single frames directly;
only bursts are concatenated. A permitted connection retry re-encodes instead
of retaining a second payload throughout every request.

Fake IP keeps two independent indexes over one immutable owned name per
mapping. The resolver borrows its query name until allocation requires
ownership. A conservative earliest-expiry bound skips unnecessary scans,
and expiry removes both indexes without a scratch collection. Wire-ID
tombstones link adjacent live entries by ID, preserving FIFO eviction
without an auxiliary queue. Closing a stream moves its pending table out
of the lock before delivering failures or dropping waiters.

Fake IP address records also carry their own previous/next recency links.
The forward index maps the shared name to its address; the reverse index
owns the mapping metadata. Touch and eviction relink existing records
without a separate collection or recency counter. At full occupancy the
evicted address is the only vacancy and can be reused directly. Snapshot
creation walks the live recency chain into the caller-owned output.
The address-sized links trade additional per-record metadata (especially
for IPv6) for avoiding a linear LRU scan and snapshot sorting.

The DNS name model stores a label count and length-prefixed label bytes
in one immutable owned allocation (empty for the root). Its constructors
validate the 255-byte wire limit before allocating. Label iteration and
suffix matching borrow packed slices; ASCII case folding never changes
the length prefixes, which are at most 63. Encoding copies the complete
label sequence at once and adds the root terminator. Cache heap estimates
account for this representation rather than the previous per-label vectors.

DomainMatcher owns canonical packed keys in separate exact, suffix and
wildcard hash indexes. Insertion transfers the original name allocation
into its key. Lookup canonicalizes one bounded stack buffer and probes
only label-aligned suffixes, in precedence order. Each key stores its
first payload inline and allocates duplicate storage only when needed.
The diagnostic path emits all matching payload references directly in
precedence order. Hash lookups are bounded by the label count; hashing
overlapping suffixes still processes their bytes, and the index trades
hash-table metadata for eliminating the full rule scan.

## Resolver data flow

```mermaid
flowchart LR
    Client[Client or in-process caller] --> Query[DNS query]
    Query --> Fake{Fake IP terminal path?}
    Fake -->|matching A/AAAA| FakeAlloc[Allocate/reuse synthetic IP]
    Fake -->|in-range PTR| FakeReverse[Reverse lookup / NXDOMAIN]
    FakeAlloc --> Answer[DNS answer]
    FakeReverse --> Answer
    Fake -->|ordinary query| Static[Static split-DNS candidate]
    Static --> Hook[Optional RouteHook]
    Hook --> Validate[Validate effective upstream group]
    Validate --> Cache{Route-scoped cache hit?}
    Cache -->|yes| Answer
    Cache -->|no| Upstream[Ordered upstream failover]
    Upstream --> CacheStore[Cache successful/negative answer by effective group]
    CacheStore --> Answer
    Answer --> Client
```

Resolver precedence is contractual:

1. validate/decode the DNS query and identify the first question used for
   routing;
2. execute terminal Fake IP handling when policy selects it;
3. compute the static split-DNS candidate;
4. invoke at most one optional route hook;
5. validate the effective group selected by static policy/hook;
6. check the cache scoped to that effective group;
7. try upstream backends in registration order;
8. cache a cacheable answer and return it.

A hook failure, unknown selected group, or selected group with no backends is
an error. DNS Lattice does not silently fall back to a different static group
after the hook has failed or selected an invalid route.

An upstream group can contain a `NameServerPool` backend (unreleased): its
pluggable `NameServerBalancer` chooses the first server, and retryable
failures try the remaining servers in cyclic registration order. The default
is `RoundRobin`. The pool owns no runtime; its member backends may require
one. Resolver observability reports the pool as one backend, while caching
remains scoped to the upstream group.

`DatagramBackend` (unreleased) implements DNS datagram handling over the
executor-neutral `DatagramProvider` and `DatagramSocket` interfaces. The
application supplies connected socket I/O, a cancellation-safe timer and a
stream fallback. A single deadline covers setup, DNS matching, optional EDNS
retry and the fallback; expiry drops the outstanding operation.
The UDP exchange encodes directly into one initialized byte region, sends
only the written range, then receives and retries EDNS using that region.
`Message::encode_into_slice` shares the existing wire encoder, with bounded
writes and no staging allocation. Wrong questions are rejected against
borrowed wire labels before owned decoding. `with_buffer_pool` accepts an
application-owned Mem Materia 0.5.0 slab with slots of at least 65535 bytes.
The exchange borrows one slot without incrementing its shared owner count;
exhaustion returns an error before socket setup, with no heap fallback.
Cancellation and completion release the slot, including before TCP fallback.
The compatibility constructor still uses a per-query `Vec`; owned response
decoding also remains in the resolver. `MessageRef` provides allocation-free
structural traversal of the original packet, including compressed name labels
and RDATA ranges. It does not validate typed RDATA; owned decoding remains
mandatory at existing acceptance boundaries. The independent ecosystem fixture
moves one Materia owner into Ethernet and IP envelopes, narrows its visible
ranges without copying, and checks UDP/DNS borrowed addresses, validation
failure ownership and slot reuse. Raw sockets, OS/device copies, reassembly and
TLS/QUIC transformations require separate verification. This is not an
end-to-end zero-copy claim.
Shared executor contracts, timers, task ownership and semaphores come from
`async-lattice` 0.5.0; DNS Lattice re-exports the same types.
Cache flight completion, connection establishment and stream closure also
use shared `Completion<T>`; the Transport Lattice adapters delegate strict
deadline racing to the common Async Lattice library. Upstream pool admission (TCP, DoT, DoQ,
DoH and DoH3) and the DoH cold-start gate use its FIFO semaphore; HTTP/1.1
negotiation is a one-shot shared completion. Pool maintenance listens to
`ChangeSignal` before inspecting connection state; state changes wake it
outside the pool lock. Pool policy, admission and wire-ID tables are separate
modules.
`StreamBackend` supplies framed DNS through the executor-neutral
`StreamProvider` and `ByteStream` interfaces. An optional bounded idle pool
reuses completed connections sequentially; pipelining is not implemented.
The provider supplies a cancellation-safe timer for connect and frame exchange.
Both phases and a single stale-connection retry share the original call budget
(`connect_timeout + read_timeout`); an expired stream is never reused.
The TCP, DoT, DoH (HTTP/1.1 and HTTP/2), DoH3 and DoQ backends reuse upstream
connections by default: a bounded pool of connections (or of QUIC connections
on one shared endpoint) is configured through `PoolConfig` with `with_pool`,
and `pool_stats` returns a `PoolStats` snapshot of its counters.
`PoolConfig::disabled` restores one connection per query, and a disabled pool
reports zeroed statistics. Pooled backends that were given an observability
sink report connection lifecycle and retry signals as `PoolEvent` values
through `ObservabilitySink::record_upstream_pool`; the pool is still
reported as one backend, its events carrying the upstream's address.
`lattice-transport` accepts typed UDP and TCP providers, and
`native-transport` supplies the Async Lattice-backed implementation.
`lattice-tls` accepts a caller-supplied TLS Lattice handshake engine.
`TransportTlsBackend` supports sequential DoT and bounded session reuse;
`TransportPipelinedTlsProvider` provides pipelined DoT for the shared pool.
The same engine handles inbound TLS via `serve_transport_tls_until`.
The previous Tokio-based backends and server remain behind the explicit
`tokio-runtime` feature. No external runtime is needed in the native path.

The typed TCP/DoT frame reader borrows complete messages from one reusable
receive buffer. A partial successor remains at its original offset while
there is space for the pending read; the reader reclaims a consumed prefix
only when necessary before growing the buffer. This is not a guarantee of
zero copying across TLS, decoded DNS records, or every frame boundary.

## DNS model and matching

DNSSEC signature cryptography uses the runtime-independent,
validation-only `dns_lattice::model::dnssec::crypto::SignatureVerifier`
boundary. It does not expose signing operations; any future signing capability
must use a separate `SignatureSigner` trait. Common
RRSIG logic checks the key identity, signer relationship, canonical RRset and
optionally time; the supplied backend verifies algorithm-specific key and
signature bytes. The 2.0 validation matrix requires `RingVerifier` to support
DNSKEY algorithms 5 (RSASHA1), 7 (RSASHA1-NSEC3-SHA1), 8, 10, 13, 14 and 15.
DS digest implementations must support types 1 (SHA-1), 2 and 4. Algorithms
5/7 and digest 1 are validation-only; DNS Lattice does not sign zones or
generate DS records.
Algorithm 12 (GOST) is unsupported, and Ed448 (16) is an explicit compatibility
deviation from RFC 9904 recommendations.
Signature verification alone does not establish a chain
of trust or validate negative DNS answers.
The independent `DsDigest` trait selects a DS digest implementation;
`dnssec-sha2` provides SHA-256 and SHA-384, while `dnssec-ring` provides the
legacy SHA-1 digest implementation. Comparing a DS digest does not authenticate
the DS record or the DNSKEY.
Algorithms 1 (RSAMD5), 3 (DSA), 6 (DSA-NSEC3-SHA1), GOST, Ed448 and
private/unknown algorithms remain
unsupported. RSA key sizes are accepted on the 1024–8192-bit boundary; 1024
bits is kept for compatibility, not recommended.
The `TrustAnchor` constructor deliberately uses a narrower DNSKEY allowlist
(8, 10, 13, 14, 15). Legacy algorithms 5/7 are accepted for verifying
received DNSKEY/RRSIG data, but not for directly configured anchor keys.
The opt-in `dnssec-validation` feature is the foundation for a future full
resolver validator and is not enabled by default. It enables `dnssec-sha2` and
`dnssec-ring`, so the helper features remain helper-only selections. It adds
`dnssec::anchors::TrustAnchorSet` (an immutable, in-memory set with the current
root KSKs 20326 and 38696, programmatic add/replace, empty-set rejection, no
file or network I/O and no RFC 5011 automatic rollover) and
`dnssec::config::{DnssecConfig, DnssecAlgorithm, DsDigestType}`.
`DnssecConfig` is non-exhaustive and additionally carries the effective NSEC3
iteration limit and the per-validation record, canonical-byte and work budgets;
additive builder methods set them, and the only NSEC3 bound is the 16-bit wire
field (no fixed application ceiling).
`delegation::verify_ds_rrset` checks one signed child DS RRset using a
caller-authenticated parent key; the caller must establish the delegation.
`Ds::verify_dnskey_rrset` checks a child DNSKEY RRset against one
authenticated DS. These operations do not yet build a full trust chain.
`DelegationProof` composes both checks for one positive delegation using one
caller-selected digest; parent trust, zone-cut validation and digest selection
remain the caller's responsibility.
`verify_positive_chain` composes supplied steps from a trusted DNSKEY and
requires each parent key to occur in the preceding authenticated DNSKEY
RRset. It neither discovers records nor proves zone cuts, negative answers,
or the final answer.
`PositiveAnswerProof` can check a supplied direct non-wildcard answer using
the final DNSKEY RRset, or the trusted anchor key when there are no delegation
steps. The NSEC proof helpers support the same direct-anchor case. The caller
must establish zone authority and cuts;
negative answers, wildcard denial proofs, alias chains and cache lifetimes
are not validated by this helper.
`response::verify_direct_positive` additionally checks the response header,
question, complete direct answer RRset and signature. Authority/additional
data and complete trust-chain TTL remain outside that response check.
`DirectAnchorBackend` applies this check to direct positive queries at a
configured trusted DNSKEY owner, bypasses the shared unvalidated cache and
fails closed outside its scope. It does not discover or follow a trust chain;
applications must wrap their entire pool to avoid unvalidated failover.
Its optional bounded cache stores only plain no-EDNS validated answers, tracks
signature-limited TTL and wall-clock rollback, and never serves stale data.
NSEC parsing checks uncompressed next names and ordered type bitmaps;
interval comparison does not by itself prove nonexistence. Signed NSEC RDATA
retains the next-name case as specified by RFC 6840 section 5.1.
NSEC3 parsing shares bitmap validation and accepts empty bitmaps for empty
nonterminals. A pluggable NSEC3 hasher with an explicit iteration limit and
an optional ring SHA-1 backend computes name hashes; it does not validate proofs.
`Nsec3NodataProof` verifies a signed exact-name NODATA case, excluding DS,
opt-out, delegation and wildcard cases; response validation remains the caller's job.
`Nsec3NodataResponseProof` additionally checks the response shape and signed
SOA in its authority section, and bounds the negative TTL by its evidence.
`Nsec3NxdomainProof` verifies a supplied closest-encloser proof and both
denial intervals without opt-out; the caller establishes cuts and response semantics.
`OptOutDelegationProof` checks opt-out evidence for a caller-established
delegation without discovering NS records.
`NodataProof` verifies the exact-owner signed NSEC case after a supplied
positive chain and rejects possible delegation points. It does not verify
NXDOMAIN, NSEC3, wildcard proofs or response-level negative caching.
`InsecureDelegationProof` handles the separate exact-owner NSEC case with NS
present and DS, SOA, CNAME and DNAME absent. This helper does not handle NSEC3.
`ApexNxdomainProof` checks next-closer and wildcard NSEC coverage only when
the closest encloser is the authenticated zone apex, rejecting potential
empty nonterminals. `EncloserNxdomainProof` also accepts a closest encloser
authenticated by its own NSEC, excluding DNAME and delegation points.

`validator::validate_response` composes these helpers into one complete offline
classification over already-received evidence: `ValidationState` returns
`Secure`/`Insecure`/`Bogus`/`Indeterminate` with a deterministic coarse reason,
supplied chain and DNSKEY/DNAME/Wildcard answer handling, and authenticated
NSEC/NSEC3 NXDOMAIN/NODATA and opt-out. The caller supplies the message, its
positive delegation path, the denial proofs and the shared time instant; the
validator never fetches records, mutates flags or touches a cache. DNAME RDATA
(type 39) stays `RData::Unknown` but is decoded strictly before use, and
malformed or compressed targets are rejected. Structural caps are fixed
(8 RRSIGs per RRset, 2 DNSKEY key-tag candidates, 32-zone chain, 64 aliases);
the configurable per-validation budgets default to 512 DNSSEC records, 1 MiB of
canonical DNSSEC bytes and 4096 work units and bound one operation only, never
cache or network capacity. A supplied NSEC3 iteration count above the effective
limit is rejected before hashing and classified `Indeterminate`, never
`Insecure`. Records and bytes are checked before canonicalization or signature
work and work units before each verifier or digest call. Authenticated secure
and negative TTLs are bounded by the RRset and RRSIG, the supplied chain and, for
negative answers, the SOA and proof lifetimes. This is the complete offline
validator; automatic discovery through the selected upstream group, AD/CD/DO
handling and resolver/cache integration remain future work.

`dns-lattice-model` owns the protocol/domain types used throughout the engine:

- DNS `Message`, `Header`, `Question`, and `ResourceRecord` wire model;
- record/class/RData types required by the implemented engine, including
  typed `RData` for SVCB (64), HTTPS (65), CAA (257) and TLSA (52) together
  with a lossless raw fallback (`RecordType::Other` / `RData::Unknown`) for
  every other record type;
- SVCB/HTTPS decoding rejects a compressed TargetName anywhere in the name,
  bounds every field to the record's RDLENGTH and requires strictly
  increasing SvcParam keys; `SvcbRdata::param` looks a parameter up by its
  numeric key; DNSSEC canonical form lowercases the TargetName and keeps the
  priority and parameter octets;
- DNS `Name` and bounded name decompression/encoding behavior;
- `DomainPattern` and `DomainMatcher<T>` with deterministic
  exact/suffix/wildcard precedence;
- `UpstreamGroupId` and `SplitDnsPolicy`.

Malformed input must return typed errors rather than panic or loop. Stage-0.6
hardening added deterministic property-style coverage for parsing, compression
bounds, and matcher precedence.

## Cache contract

The resolver owns an in-memory answer cache that respects positive TTLs and
RFC 2308-style negative caching. Cache identity includes the effective
upstream group in addition to the DNS question identity. This is required by
dynamic routing: a response obtained from one route must never satisfy a query
that the hook routes to another group. The query's RD bit and EDNS DO bit
(RFC 3225) are also part of the identity.

Only clean answers are stored (opcode QUERY, `TC=0`, a well-formed OPT record
with EDNS extended RCODE 0 if any, and `NOERROR` with records, `NXDOMAIN`, or
`NODATA`), with the OPT record removed, record TTLs capped by default at one
day (positive) or one hour (negative) and a negative lifetime of min(SOA TTL,
SOA `MINIMUM`), or 60 s without an SOA. `CacheConfig` changes the TTL bounds
and the no-SOA lifetime. A hit counts every TTL down by whole elapsed
seconds, echoes the current query's id, question, and RD bit, clears AA, and
preserves record order.

The store is private to the facade crate and bounded in memory. It is split
into a power-of-two number of shards, each behind its own lock, so concurrent
queries contend only when they hit the same shard. The key is one canonical
byte string — effective group index, type, class, the RD and DO bits, and the
lowercased wire form of the name — built in a stack buffer and hashed once
with a per-resolver keyed hash (resistant to hash flooding); the hash's high
bits select the shard and every hit compares the full key bytes, so a hash
collision replaces the older key and never serves a mismatched answer. A
shard lock covers only the lookup and a reference-count increment; the
response is built after it is released, and observability callbacks never run
under it.

Every shard owns an equal share of `CacheConfig::max_bytes` (16 MiB by
default). The cost of an entry is a deterministic structural estimate of its
heap use, computed once on insert. The bound is enforced synchronously on
every insert, which evicts one entry at a time until the shard is within its
share (a background cleaner could be outrun by an attacker); an entry costing
more than an eighth of the share is not stored, and the cache is never
flushed as a whole. Eviction takes an expired entry first, earliest expiry
first. Otherwise it follows S3-FIFO: new keys enter a small queue (10 % of
the share) and leave it for a main queue only if they were hit, so one-hit
names, such as random-subdomain NXDOMAIN floods, are dropped while the
reused set stays; a ghost ring remembers only the hashes of dropped keys so a
returning key enters the main queue directly. An expired entry is never
promoted. `CacheConfig::disabled()` configures no store at all.

A query uses the cache only with exactly one question, opcode QUERY, and no
EDNS Client Subnet option or EDNS option other than NSID, COOKIE, TCP
keepalive and Padding; any other query bypasses the cache and coalescing, so
a client-specific answer is never shared.

Concurrent misses for one cache key are coalesced (`CacheConfig::coalesce`,
on by default). A private registry of flights, sharded by the same canonical
key bytes and keyed hash as the store, holds one shared state and notification
event per key. The first miss registers a flight and leads: it re-checks the cache, runs the
ordered failover loop, inserts a cacheable answer into the store, then
unregisters the flight and publishes its outcome to the followers that
joined. A query arriving after an uncacheable, rejected, or invalidated answer
may start a new flight. A follower registers a cancellable listener and answers from the published
outcome (a cacheable answer rebuilt like a hit, an uncacheable answer such
as `SERVFAIL` with only its transaction fields replaced, or the leader's
error); it emits `CacheMiss`, then `CacheEvent::Coalesced` through the
defaulted `ObservabilitySink::record_cache`, then its terminal event, and
no upstream event. Nothing is spawned: a leader that is cancelled
publishes an abandoned state from a drop guard and unregisters, and the
first waiting follower to re-register becomes the new leader, so the scheme
works on any executor. A purge epoch counter is checked under the shard lock
when a leader inserts, so an answer fetched before an invalidation is
returned and published but not stored. A flight shard lock covers only one
map operation.

`Resolver::clear_cache`, `purge` and `purge_subtree` first bump the purge
epoch and then lock the shards one at a time, so an insert that already passed
its epoch check holds a shard lock and is removed by the sweep, and any later
insert is refused. `purge` and `purge_subtree` scan the slots of every shard
and compare the name part of each stored key (the key layout puts the group,
type, class and shape first, so one purge covers all of them); subtree
matching only tests suffixes that begin at a label boundary. A flush resets
the shard but keeps its counters. `Resolver::cache_stats` sums per-shard
counters kept under the shard locks (inserts, evictions, expirations,
oversized rejections, entries, bytes) with three relaxed atomics for lookup
outcomes (hits, misses, coalesced) and a refresh counter; it takes no lock
longer than one shard and does not stop queries. A query that missed, led,
and found an answer stored in the meantime reports `CacheMiss` and counts as
a miss, so `hits` can slightly undercount the answers the store served.

Prefetch (`CacheConfig::prefetch`, off by default) and the serve-stale client
timeout are the only features that spawn. The resolver is a thin handle over a shared inner state (`Arc`) plus a
set of refresh task handles; the tasks hold the inner state, never the handle,
so dropping the `Resolver` drops the set and aborts every refresh. Each entry
counts its fresh hits and carries a one-shot `refreshing` flag. A fresh hit
that has reached the hit threshold, is within the configured share of the
entry's lifetime from its expiry, finds fewer than 256 running refreshes and
a configured `BackgroundExecutor`, and wins the flag, registers a flight for the key as
leader (backing off if another query already leads one) and spawns a task
that runs the same failover loop and insert as a miss, against the hit's
group without running the hook again, and publishes to any follower that
joined. It emits only `CacheEvent::RefreshStarted` and
`CacheEvent::RefreshCompleted` with a fresh correlation id, never an
`ObserveEvent`, and honours the purge epoch like any leader. Without a
configured executor nothing happens and nothing panics. The task-set lock is held only
to reap finished tasks and spawn; no sink callback runs under it.

Serve-stale (`CacheConfig::serve_stale`, off by default) and failure caching
(`CacheConfig::failure_cache`, off by default) reuse the same store. An entry
carries a retention instant beyond its expiry, and the store's expiry index
and eviction use that instant, so an expired answer stays inside the byte
bound until it is evicted or its stale window ends. A lookup classifies what
it finds against the clock: fresh (the ordinary hit path), a remembered
failure (served without an upstream call), an expired answer inside its
recheck window (served stale without a call), or an expired answer to refresh.
A refresh is the ordinary leader: it takes the in-flight registry, queries the
group, and on an error, `SERVFAIL` or `REFUSED` serves the stale answer with
a short TTL and Extended DNS Error 3 instead, marks the entry's recheck
deadline (an atomic, so followers and later queries read it without a lock),
and publishes a stale outcome so every follower is answered the same way. A
refresh never overwrites an answer with a failure, and only `NOERROR` and
`NXDOMAIN` replace one. A failure entry is an ordinary entry carrying the
error or the `SERVFAIL`/`REFUSED` answer and its backoff; it expires after the
backoff but is retained for the longest backoff so the next failure doubles
it, a success removes it, and the purge epoch keeps a flush from being
undone by a call that was already running. With a client timeout the leader
hands the refresh to the same task set as prefetch (the task holds
the inner state, never the handle) and waits on a follower of its own flight
with a timer; on expiry, or if the task is abandoned, it serves stale while
the task goes on to store the answer. Without coalescing or an executor the
query waits inline.

Every answer the resolver returns — cache hit, Fake IP, or fresh upstream
answer — is aligned with the query's EDNS(0) state: without a query OPT
record the answer has none; with one, an answer lacking a valid OPT record
gets a fresh one (1232 bytes, version 0, the query's DO bit, no options),
while a fresh upstream OPT record is kept as received.

Fake IP terminal answers bypass the ordinary answer cache because their
lifetime is governed by the Fake IP mapping itself.

## Fake IP contract

`fakeip::FakeIpPool` is synchronous and internally synchronized so it can be
shared by concurrent resolver calls. A pool may configure IPv4, IPv6, or both.
For each family it provides:

- deterministic domain -> synthetic-address allocation/reuse;
- address -> active-domain reverse lookup;
- bounded inclusive address ranges;
- per-family LRU eviction when a configured range is full;
- required whole-second TTL and expiry;
- caller-owned in-memory snapshot/restore of live mappings and LRU state.

`FakeIpPolicy` makes resolver synthesis explicit. Matching IN A/AAAA queries
return a local synthetic answer; canonical PTR queries for configured ranges
return the active mapping or NXDOMAIN. A selected but disabled address family
returns local NODATA. Emitted DNS TTL never exceeds the mapping's remaining
lifetime.

HTTPS (type 65) and SVCB (type 64) answers carry `ipv4hint`/`ipv6hint`
addresses that would expose the real target and bypass the Fake IP mapping.
The independent, default-off `ResolverBuilder::fake_ip_https_svcb_nodata`
opt-in answers a policy-matched IN HTTPS/SVCB question locally with an empty
NOERROR (NODATA). Like other Fake IP terminal answers it is produced before
route-hook selection, cache lookup/coalescing, and upstream, and it is not
cached; EDNS(0) OPT alignment is unchanged. When the option is off, the name
does not match, or the class is not IN, HTTPS/SVCB resolves through the
ordinary pipeline. Other Fake IP types are unaffected, and the opt-in is
order-independent in the builder chain and inert without Fake IP configured.

The crate supplies no durable persistence or serialization format for
snapshots.

## Route-hook contract

`hooks::RouteHook` is an optional, one-at-a-time selection boundary. The hook
receives the first DNS question and tentative static upstream group and returns
one of two decisions:

- `Use(group)` — use a caller-selected existing upstream group;
- `Abstain` — keep the static candidate.

The hook cannot receive resolver/backend handles, rewrite DNS answers, mutate
cache policy, perform resolver re-entry, or gain OS/network side-effect
authority through DNS Lattice. Hook implementations own their own timeout,
retry, cancellation cleanup, and any external integration they choose to call.

Dropping the resolver future drops the in-flight hook future. Same-resolver
re-entry is prohibited because it can create recursion/deadlock semantics that
do not belong in the routing boundary.

## Observability contract

`observability::ObservabilitySink` is opt-in, synchronous, and
non-authoritative. The resolver emits immutable bounded events describing
query receipt, Fake IP terminal behavior, route selection/hook outcomes,
cache hit/miss, upstream attempts/outcomes, timeouts, and terminal failures.

The sink contract has strict isolation properties:

- cache signals outside the ordered stream (currently a query that joined
  another's in-flight upstream call) arrive as `observability::CacheEvent`
  through `ObservabilitySink::record_cache`, a defaulted method that existing
  sinks need not implement;
- upstream connection-pool signals (a pooled connection opened or closed,
  with a reason, and a query resent on a fresh connection) arrive as
  `observability::PoolEvent` through the defaulted
  `ObservabilitySink::record_upstream_pool`. A backend has no handle to the
  resolver's sink, so the sink is given to the backend's
  `upstream::PoolConfig::observability_sink`; it is called outside every pool
  lock and its panics are ignored, like the resolver's own sink;
- callbacks cannot alter a resolver decision or answer;
- callbacks receive no resolver/backend handles or privileged OS authority;
- resolver locks are released before callbacks run;
- a callback panic is isolated from resolver correctness;
- DNS Lattice does not create a background logging queue or require a logging
  framework.

Applications may adapt these events to tracing, metrics, logs, or telemetry
outside the crate.

## Upstream transport contract

`upstream::UpstreamBackend` is asynchronous. A matched upstream group owns an
ordered list of backends. The resolver tries them in registration order;
timeout/transport/TLS failures may advance to the next backend. If all
backends fail, the last failure is returned and no successful answer is
inserted into the cache.

Every built-in backend checks that a decoded response answers its query
before returning it: `QR` must be set and the question section must match the
query's (name compared case-insensitively, plus type and class). UDP, TCP,
and DoT also require the response message id to equal the query id; DoH and
DoQ do not compare it, because RFC 8484 and RFC 9250 use id 0 on the wire
(the DoQ backend sends its query with id 0). DoH and DoQ return the response
with the caller's query id. The UDP backend drops a datagram that does not
decode or does not match, and keeps waiting until its timeout. TCP, DoT,
DoH (including HTTP/3), and DoQ report undecodable or mismatching upstream
answers as `Error::Transport`, so the resolver can fail over to the next
backend. A malformed answer attributable to a waiting query is not eligible
for a pool's local connection retry. In pooled TCP/DoT, a frame too short to
identify a query closes the connection and its waiters follow the existing
connection-level retry rule. Inbound request parsing retains its parse errors.

Implemented transports:

| Transport | Cargo feature | Notes |
|---|---|---|
| UDP | default | Falls back to TCP when a response is truncated (`TC=1`). |
| TCP | default | RFC 1035 length-prefixed framing. |
| DoT | `dot` | TLS via `rustls`/`tokio-rustls`. |
| DoH HTTP/1.1 + HTTP/2 | `doh` | TLS/HTTP via `hyper`/`hyper-rustls`. |
| DoH HTTP/3 | `doh` | QUIC/HTTP3, ALPN `h3`, TLS 1.3. |
| DoQ | `doq` | QUIC, ALPN `doq`, TLS 1.3. |

Encrypted features are default-off so the baseline UDP/TCP build does not
inherit TLS/HTTP/QUIC dependency weight.

## Inbound server contract

`server::ServerBuilder` embeds an `Arc<Resolver>` and may bind multiple
listener types:

- UDP and TCP in the baseline build;
- DoT with `dot`;
- DoH over HTTP/1.1/HTTP/2 and DoH3 over HTTP/3 with `doh`;
- DoQ with `doq`.

The host supplies TLS/QUIC server configuration and certificate material.
DNS Lattice does not provision certificates or request privileged ports.
Resolver errors are represented as DNS `SERVFAIL` answers where the inbound
protocol has a valid DNS request to answer; malformed requests that cannot be
reliably associated with a DNS transaction follow the listener's documented
protocol validation behavior.

Every listener answers through one shared EDNS(0) path (RFC 6891):

- a query with more than one OPT record, or an OPT record that does not
  parse (a non-root owner name, or an option that overruns the record
  data), gets a local `FORMERR` carrying one bare server OPT record
  (the server's payload size, version 0, DO clear, no options), as RFC 6891
  §7 requires so the client can tell a format error within EDNS from a
  server without EDNS;
- a query with an EDNS version above 0 gets a local `BADVERS` (extended
  RCODE 1) carrying the server's OPT record;
- neither reaches the resolver; any other query is resolved, and its answer
  carries exactly one OPT record — advertising the server's payload size,
  version 0, and keeping an upstream OPT record's DO bit and options, or the
  query's DO bit when it is fresh — if and only if the query had one.

`ServerBuilder::edns_udp_payload_size` sets the server maximum (default
1232 bytes, never below 512). A UDP answer is limited to 512 bytes for a
non-EDNS client and to min(client payload size raised to 512, server
maximum) for an EDNS client; a larger answer is sent with empty sections and
`TC=1`, keeping its OPT record. Stream transports are never truncated.

On the upstream side `UdpBackend` adds no OPT record by default.
`UdpBackend::with_edns_udp_payload_size` opts in: a query without any OPT
record is sent with one advertising the configured payload size (at least
512, DO clear, no options), while a query that has an OPT record, valid or
not, is forwarded unchanged. If the upstream answers `FORMERR` or `NOTIMP`
without an OPT record (RFC 6891 §7), the original query is resent once
within the same deadline. The OPT record is removed from the returned
answer, so the cache and the client see the same message as without the
opt-in; an answer whose OPT record carries a nonzero extended RCODE becomes
`Error::Transport` (retryable, so the resolver fails over), because the
code cannot be shown to a client without EDNS. A truncated answer still
falls back to TCP with the original query. TCP, DoT, DoH and DoQ backends
never add an OPT record.

## Concurrency and ownership

- Resolver operations are asynchronous and may run concurrently.
- Shared mutable state is synchronized internally and is not exposed as
  unsynchronized public interior mutability.
- Server ownership/lifecycle is explicit: configure, bind, serve, shut down.
- No process-wide resolver, cache, hook, sink, or Fake IP singleton exists.
- Cancellation is represented by dropping futures rather than hidden worker
  ownership in the core resolver path.

## Platform and validation contract

The cross-platform promise is executable in CI. Linux, Windows, and macOS run
workspace format/lint/check/test/doc validation. The facade also runs strict
per-feature check/test/rustdoc coverage for:

- `--no-default-features`;
- `dot`;
- `doh`;
- `doq`;
- `--all-features`.

CI additionally lists package contents for the workspace and executes the
hermetic release-automation regression. These validation paths do not publish
crates or require privileged OS networking.

## Stage 1.0 stabilization boundary

Stage 1.0 was intentionally about commitment rather than a new feature
family, and is now complete:

- audited every public module/type/trait/method for accidental exposure and
  full rustdoc coverage (`#![warn(missing_docs)]` on every publishable
  crate; 0 warnings under strict rustdoc);
- decided and documented the compatibility surface protected by SemVer;
- verified package contents and docs.rs behavior for the final public
  surface;
- synchronized README, architecture, roadmap, changelog, security/support,
  and crate documentation with the frozen API;
- published `dns-lattice`, `dns-lattice-core`, and `dns-lattice-model` as
  `1.0.0` on crates.io.

Within the `1.x` line, ordinary SemVer now applies: additive public API is a
minor release, compatible fixes are patch releases, and a breaking change to
anything documented above requires an explicit, user-authorized major
version bump.

After `1.0.0`, ordinary SemVer compatibility requirements apply to the frozen
public contract.

## Executable dependency boundaries and migration debt

The four-crate graph is checked by [scripts/check_architecture.py](scripts/check_architecture.py)
using Cargo metadata without resolving external packages. Core is independent;
Model uses Core and optional DNSSEC primitives. Async coordination uses the
shared Async Lattice contracts, Core and Model. The facade composes these
layers, Mem Materia packet storage, and optional Transport, TLS and HTTP integrations.

The existing opt-in Tokio/DoT/DoH/DoQ compatibility declarations and test
edges are explicitly inventoried as migration debt, not a target runtime
architecture. The default feature set remains empty. Native Lattice profiles
must not activate legacy profiles or their optional dependencies; removal of
legacy declarations is a coordinated policy update, not automatic acceptance
of new runtime dependencies. Existing resolved dependency-tree and feature
matrix checks remain required.

Run from the root with Python 3 and Cargo (MSRV Rust 1.100):

```sh
python3 scripts/check_architecture.py --self-test
python3 scripts/check_architecture.py
python3 scripts/check_architecture.py --resolved
```

This independent workflow checks declared edges, kinds, targets, internal
package identity and requested/default features. The resolved all-features
check requires single published Async/Materia 0.5.0 and Cap Potentia 0.1.0
identities and a common revision per Transport, TLS, QUIC and HTTP family.
It does not prove DNS
correctness, complete legacy retirement or transitive runtime isolation.
