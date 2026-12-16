<div align="center">

# 🧭 dns-lattice

> Development baseline: defaults are empty; native UDP/TCP is available with
> `lattice-transport` and `linux`, `windows` or `macos`. The new
> `DatagramBackend::with_transport` constructor composes the UDP provider
> and bounded TCP fallback without Tokio or async-io. Socket setup, EDNS
> retry and TCP fallback share one deadline from the injected runtime clock.
> Older examples using
> the legacy UdpBackend/ServerBuilder require explicit `tokio-runtime`.

### A Programmable, Embeddable DNS Resolver and Server Engine for Rust

[![crates.io](https://img.shields.io/crates/v/dns-lattice.svg?cacheSeconds=86400)](https://crates.io/crates/dns-lattice)
[![docs.rs](https://img.shields.io/docsrs/dns-lattice?cacheSeconds=86400)](https://docs.rs/dns-lattice)
[![Downloads](https://img.shields.io/crates/d/dns-lattice.svg?cacheSeconds=86400)](https://crates.io/crates/dns-lattice)
[![CI](https://github.com/F000NKKK/dns-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/dns-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://github.com/F000NKKK/dns-lattice/blob/main/LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-lightgrey.svg)](https://github.com/F000NKKK/dns-lattice)

![Linux](https://img.shields.io/badge/Linux-supported-success)
![Windows](https://img.shields.io/badge/Windows-supported-success)
![macOS](https://img.shields.io/badge/macOS-supported-success)

[Overview](#-overview) • [Installation](#-installation) • [Quick Start](#-quick-start)
• [How It Works](#-how-it-works) • [Transports](#-transports)
• [Safety](#-safety-and-responsibility)

</div>

---

## 📖 Overview

The application-facing crate of [DNS Lattice](https://github.com/F000NKKK/dns-lattice): an
embeddable DNS resolver and server engine with split DNS, a TTL-aware cache with an estimated byte budget scoped by
upstream group, Fake IP, dynamic route selection, structured observability, and UDP/TCP/DoT/DoH/DoQ
transports in both directions. It is for Rust applications that need custom DNS behavior: the
host application owns the process and configuration, while this crate owns DNS protocol
handling, resolution, serving, routing, cache behavior, and transport execution. It is a
library, not a standalone CLI, config-file, or service product.

It re-exports the model and shared error crates through canonical `dns_lattice::*` domain
modules; flat root aliases are intentionally not exposed:

- `core`: shared `Error` / `Result`;
- `model`: DNS messages, records, names, domain matcher, split-DNS policy, upstream-group IDs;
- `engine`: `Resolver` / `ResolverBuilder` (routing, cache, ordered failover);
- `cache`: `CacheConfig` for the answer cache (memory bound, shard count, TTL limits), passed
  to `ResolverBuilder::cache`;
- `upstream`: the `UpstreamBackend` trait (implement it for your own transport) and the
  built-in UDP, TCP, DoT, DoH, DoH3, and DoQ backends. `HttpBackend` also accepts
  a caller-provided `DohTransport` without a Tokio dependency;
- `server`: `RequestHandler` for runtime-independent handling of UDP and stream messages;
  `TransportDatagramListener` and `serve_transport_streams_until` provide typed UDP/TCP I/O;
  `serve_transport_tls_until` adds DNS-over-TLS using TLS Lattice;
  `serve_transport_doh_http1_until` (feature `lattice-http`) adds inbound HTTP/1.1
  DoH GET and POST through HTTP Lattice. Configure the path and connection/time
  limits with `DohHttp1Config` and supply a TLS Lattice handshake with duplex
  support. Offer HTTP/1.1 rather than h2 on this listener. With `lattice-http2`,
  `serve_transport_doh_http2_until` requires h2 ALPN and accepts one request
  per authenticated connection via the same DNS policy and `NativeDohListenerSettings`.
  Opt in to `serve_transport_doh_http2_sequential_until` for several replies on one
  connection. The explicit reply count includes HTTP errors; the listener keeps
  one absolute I/O deadline per connection after TLS, including idle time. It
  does not add multiplexing or native client connection reuse.
  `serve_datagrams_until` and `serve_streams_until` poll bounded concurrent
  requests and connections without spawning. The UDP loop decodes directly
  from its reusable receive buffer and retains only parsed messages.
  The application controls scheduling and shutdown. `Server` / `ServerBuilder` provide the existing Tokio-based inbound listeners over a shared
  `Arc<Resolver>`, with `serve` and `serve_until`;
- `fakeip`: `FakeIpPool` / `FakeIpPolicy`; `hooks`: the `RouteHook` dynamic route-selection
  hook; `observability`: the `ObservabilitySink` event sink.

## 📦 Installation

Version `1.2` includes the cache, EDNS and connection-pooling APIs described
here. Consult the matching release tag and changelog when using another version.

```toml
[dependencies]
dns-lattice = "1.2"
tokio = { version = "1.53.1", features = ["rt-multi-thread", "macros"] }

# Encrypted transports are opt-in:
# dns-lattice = { version = "1.2", features = ["dot", "doh", "doq"] }
```

Encrypted transport features are default-off. The optional `tls-aws-lc` feature
selects a provider without enabling TLS itself; baseline UDP and TCP still
use Tokio. MSRV: Rust 1.100.

- `dot`: DNS-over-TLS (`rustls`, `tokio-rustls`, `webpki-roots`);
- `lattice-http2`: native outbound DoH GET/POST via `LatticeDohTransport::new_http2`.
  The TLS client must offer h2 ALPN and verify the peer. The transport requires negotiated h2,
  uses one request per connection, and never falls back to HTTP/1.1.
- `doh`: DNS-over-HTTPS over HTTP/1.1, HTTP/2, and HTTP/3 (`hyper`, `hyper-rustls`, `h3`,
  `quinn`);
- `doq`: DNS-over-QUIC, without the HTTP stack (`quinn`, `rustls`, `webpki-roots`).

## 🎓 Quick Start

```rust,no_run
use std::{net::SocketAddr, sync::Arc, time::Duration};

use dns_lattice::{
    core::Result,
    engine::Resolver,
    model::{SplitDnsPolicy, UpstreamGroupId},
    server::ServerBuilder,
    upstream::{UdpBackend, UdpBackendConfig},
};

async fn run() -> Result<()> {
    let group = UpstreamGroupId::new("default");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();

    let resolver = Arc::new(
        Resolver::builder(policy)
            .backend(
                group,
                UdpBackend::new(UdpBackendConfig {
                    server: "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
                    timeout: Duration::from_secs(5),
                    bind_addr: None,
                }),
            )
            .build(),
    );

    let server = ServerBuilder::new(resolver)
        .udp_addr("127.0.0.1:5353".parse().unwrap())
        .bind()
        .await?;

    server.serve().await?;
    Ok(())
}
```

`Resolver` owns routing, cache, and failover; `Server` owns inbound listening and protocol
framing; `UpstreamBackend` implementations own outbound transport. Split DNS with failover,
DoT, Fake IP, route hooks, observability, and graceful shutdown are shown in the
[repository examples](https://github.com/F000NKKK/dns-lattice#-examples).

## 🔄 How It Works

**Pipeline.** For an ordinary query the resolver takes the static split-DNS candidate
(deterministic exact/suffix/wildcard precedence), lets the optional route hook replace it,
validates the effective upstream group, consults the cache scoped to that group, then tries
the group's backends in order. Fake IP is a terminal path before routing, cache, and
upstreams when its policy selects the query.

**Cache.** Answers are cached in memory by DNS TTL, with negative caching. Ordinary cache
identity includes the effective upstream group and the query's RD and EDNS DO bits, so equal
questions routed to different groups never share an answer. Answers are stored without their OPT
record; an answer to an EDNS(0) query always carries one, and an answer to a plain query never
does. The cache is sharded and bounded to about 16 MiB by default (an estimate of heap use),
enforced on every insert by evicting expired entries first and then using S3-FIFO, which
gives reused entries additional protection but does not guarantee their retention. Use
`ResolverBuilder::cache(CacheConfig::new().max_bytes(..))` to change the bound, the shard count,
or the TTL limits (positive 0 s to 86 400 s, negative 0 s to 3 600 s by default), or
`CacheConfig::disabled()` to keep nothing.

**Route hook.** `ResolverBuilder::route_hook` takes one `RouteHook`, which receives the first
question and the tentative static group and returns `RouteDecision::Use(group)` (a
registered, nonempty group) or `Abstain` (keep the static candidate). A hook error, unknown
group, or empty group is a resolver error with no cache or upstream fallback. Hooks are
selection-only: they receive no resolver or backend handles, client transport metadata, or
OS/network side-effect authority. Hook implementations own timeout, retry, cancellation
cleanup, and external integration, and must not re-enter the same resolver.

**Fake IP.** `FakeIpPool` allocates synthetic addresses from optional inclusive IPv4/IPv6
ranges, safe for concurrent use, with deterministic domain-to-address allocation and reuse,
reverse lookup of active mappings, per-family LRU eviction when a range is full, a required
whole-second TTL and expiry, and caller-owned, process-local, in-memory snapshot/restore.
With `ResolverBuilder::fake_ip`, matching IN A/AAAA queries get a local synthetic answer, a
selected but disabled family gets NODATA, and a canonical PTR inside a configured range gets
the active mapping or NXDOMAIN. These answers bypass the answer cache and upstreams, and
their TTL never exceeds the mapping's remaining lifetime. HTTPS and SVCB answers carry real
`ipv4hint`/`ipv6hint` addresses that would bypass the mapping; the default-off opt-in
`ResolverBuilder::fake_ip_https_svcb_nodata` answers a policy-matched IN HTTPS/SVCB query
locally with empty NOERROR (NODATA), terminal before the route hook, cache, and any upstream,
so those hints never leak. When it is off, or the name does not match or the class is not IN,
those queries resolve normally. EDNS(0) alignment matches other local Fake IP answers. The
crate does not serialize snapshots or persist Fake IP state durably.

**Observability.** An optional synchronous `ObservabilitySink` receives immutable, bounded
events for query receipt, Fake IP, route and hook decisions, cache hit/miss, upstream
attempts and outcomes, timeouts, and terminal failures. Callbacks cannot change routing,
cache state, retries, or answers, receive no resolver or backend handles, run after resolver
locks are released, and have their panics isolated from resolver correctness. The crate
requires no logging or tracing framework and owns no background telemetry queue. Cache
signals outside that ordered stream, such as a query joining another query's in-flight
upstream call, arrive as `CacheEvent` through the defaulted `record_cache` method. Pooled
upstream connections report `PoolEvent` (opened, closed with a reason, a query retried)
through the defaulted `record_upstream_pool` method; attach the sink to the backend with
`PoolConfig::observability_sink`. Concurrent
identical cache misses share one upstream query (`CacheConfig::coalesce`, on by default);
queries carrying an EDNS Client Subnet or other non-basic EDNS option bypass the cache and
that coalescing.

**Cache control.** `Resolver::clear_cache`, `purge(name, rtype)` and `purge_subtree(zone)`
flush cached answers (for example after a network or VPN change) and return the number of
entries removed; a flush also stops in-flight queries from storing the answer they were
fetching. `Resolver::cache_stats()` returns a `CacheStats` snapshot (entries, estimated
bytes, hits, misses, coalesced queries, inserts, evictions, expirations, oversized
rejections and background refreshes).

**Prefetch.** Opt-in via `CacheConfig::prefetch(Some(Prefetch::new()))`: a fresh hit on an
entry that has served at least two hits and has at most 10% of its lifetime left starts one
background refresh on the executor supplied to `ResolverBuilder::executor` (none if absent). The
refresh shares the in-flight registry with ordinary misses, never duplicates an upstream
call, emits `CacheEvent::RefreshStarted`/`RefreshCompleted` rather than `ObserveEvent`s, and
is aborted when the `Resolver` is dropped. Without prefetch (or the serve-stale client
timeout below) the resolver spawns no tasks.

**Serve-stale and failure caching.** Both are opt-in. `CacheConfig::serve_stale(Some(ServeStale::new()))`
keeps expired answers for up to a day (RFC 8767): a query that finds one asks the upstream first
and, if that fails (every backend, or `SERVFAIL`/`REFUSED`), gets the expired answer with a 30 s
TTL and, for an EDNS client, Extended DNS Error 3. A failed refresh opens a 30 s window in which
queries are answered stale without an upstream call, so a dead upstream sees one call per stale
name. `ServeStale::client_timeout` answers stale after a delay while the refresh finishes in a
background task; it needs coalescing and a configured executor. `CacheConfig::failure_cache(Some(FailureCache::new()))` (RFC 9520) remembers a
failed resolution for 1 s, doubling to at most 30 s, and answers the same error without an
upstream call; a stale answer takes precedence. Events: `CacheEvent::StaleServed` and
`CacheEvent::FailureServed`; counters: `CacheStats::stale_hits` and `CacheStats::failure_hits`.

Details: [ARCHITECTURE.md](https://github.com/F000NKKK/dns-lattice/blob/main/ARCHITECTURE.md#resolver-data-flow)
and [docs.rs](https://docs.rs/dns-lattice).

## 🔐 Transports

Upstream backends are async. A group's backends are tried in registration order; timeout,
transport, and TLS failures can fall over to the next one, and if all fail the last error is
returned. Each built-in backend checks that a response answers its query before returning
it: `QR` must be set and the question must match; the message id must match too, except on
DoH and DoQ, where a server may answer with id 0 (the response is returned with the
caller's id).

- **UDP** (default): `UdpBackend` / `udp_addr`; falls back to TCP when a response has `TC=1`.
  `UdpBackend::with_edns_udp_payload_size` (off by default) adds an OPT record to queries that have
  none, retries once without it after `FORMERR`/`NOTIMP`, and strips it from the answer.
- **Executor-neutral UDP** (unreleased): `DatagramBackend` uses a caller-supplied
  `DatagramProvider` and stream fallback. The provider supplies sockets and a
  cancellation-safe `sleep` timer. A single timeout covers setup, UDP I/O,
  optional EDNS retry and stream fallback; expiry cancels the pending operation.
  For pooled packet storage, pass a `mem_materia::native::SlabPool` from the
  canonical `mem-materia = "=0.2.0"` dependency (feature `native`) to
  `DatagramBackend::with_buffer_pool`. Each slot must hold at least 65535
  bytes. One borrowed lease spans send, receive and EDNS retry; exhaustion
  fails before socket setup without a heap fallback. The slot is released on
  cancellation, error, success and before TCP fallback. The compatibility
  constructor still allocates a per-query wire buffer; decoded responses are
  still owned.
- **TCP** (default): `TcpBackend` / `tcp_addr`, RFC 1035 framing.
  Shared executor contracts, timers and semaphores are provided by
  `async-lattice`, re-exported under the existing DNS Lattice paths.
  Cache and transport completion use shared `Completion<T>` and the
  Transport Lattice adapters use the shared deadline race. Upstream pool admission
  and the DoH cold-start gate also use the common FIFO semaphore.
  Pool maintenance uses shared change notifications without Tokio Notify.
- **Executor-neutral TCP** (unreleased): `StreamBackend` uses a supplied
  `StreamProvider` and can be the fallback for `DatagramBackend`. It supports
  an opt-in bounded idle connection pool; pipelining is not yet implemented.
  The provider supplies a cancellation-safe `sleep` timer. Connect, frame
  exchange and a stale-connection retry share one call budget, with separate
  phase caps. Expired connections are discarded.
- **Native UDP/TCP** (unreleased, `native-transport`):
  use `DatagramBackend::with_transport` for UDP with TCP fallback and
  `TransportTcpProvider` with `PipelinedStreamBackend` for TCP.
- **Native DoT** (unreleased, `lattice-tls`): use `TransportTlsBackend` for
  sequential exchanges or `TransportPipelinedTlsProvider` for pipelining.
  Choose `lattice-tls-ring` or `lattice-tls-aws-lc` for the TLS Lattice
  crypto backend, then supply the client or server certificate policy.

In unreleased `main`, the existing Tokio-based UDP/TCP backends and server
require `tokio-runtime` (explicit opt-in; also enabled by `dot`, `doh`,
and `doq`). With defaults disabled, `native-transport,lattice-tls-ring` uses the
new backends without Tokio or AWS-LC in normal dependencies.
- **DoT** (`dot`): `DotBackend` / `dot_addr`, over `rustls`/`tokio-rustls`.
- **DoH** HTTP/1.1 + HTTP/2 (`doh`): `DohBackend` / `doh_addr`, over `hyper`/`hyper-rustls`.
- **DoH3** HTTP/3 (`doh`): `Doh3Backend` / `doh3_addr`, over `h3`/`quinn`, ALPN `h3`, TLS 1.3.
- **DoQ** (`doq`): `DoqBackend` / `doq_addr`, over `quinn`, ALPN `doq`, TLS 1.3.

Names are given as backend type / `ServerBuilder` listener method. The TCP, DoT, DoH
(HTTP/1.1 and HTTP/2), DoH3 and DoQ clients reuse connections by default (`PoolConfig`); the UDP
client opens a fresh socket per query. The host provides TLS/QUIC server configuration
and certificate material for the listeners. The inbound UDP listener answers an EDNS(0) client
with up to min(max(its advertised payload size, 512), 1232 bytes) — `ServerBuilder::edns_udp_payload_size`
changes the maximum, never below 512 — and a plain client with up to 512 bytes; larger answers
are truncated (`TC=1`) for a TCP retry. Malformed OPT records get a local `FORMERR` that carries a
bare server OPT record (RFC 6891 §7), and EDNS versions above 0 a local `BADVERS`. Contract details:
[upstream](https://github.com/F000NKKK/dns-lattice/blob/main/ARCHITECTURE.md#upstream-transport-contract)
and [server](https://github.com/F000NKKK/dns-lattice/blob/main/ARCHITECTURE.md#inbound-server-contract).

## 💻 Platforms

Linux, Windows, and macOS. CI on each runs the workspace format, lint, check, test, and doc
gates, plus strict per-feature check, test, and rustdoc for `--no-default-features`,
`native-transport`, TLS Lattice with ring and aws-lc, `dot`,
`doh`, `doq`, and `--all-features`. Tests use local loopback servers; CI does not contact
public resolvers. CI also lists package contents and runs a hermetic release-automation
regression; validation does not publish crates. The `tokio-runtime` backends and listeners
require a Tokio runtime; the new datagram, stream and TLS providers do not. See the
[platform matrix](https://github.com/F000NKKK/dns-lattice#-supported-transports-and-platforms)
and [troubleshooting](https://github.com/F000NKKK/dns-lattice#-troubleshooting).

## 🔒 Safety and Responsibility

This crate performs ordinary socket, TLS, and QUIC networking. It does not mutate OS DNS
configuration or manage TUN/TAP devices; those belong to the host application or sibling
Lattice components. Binding privileged ports, configuring the OS resolver, and provisioning
certificates are host responsibilities. Route hooks and observability sinks do not receive
privileged runtime handles from DNS Lattice; an application that intentionally performs side
effects from its own hook or sink implementation is responsible for those effects.

## 📌 Status

**Version `1.2.0` is published** on crates.io. Its built-in transports and server listeners
require Tokio; unreleased `main` adds caller-driven UDP, TCP and DNS-over-TLS.
Full DNSSEC validation is not implemented. The published message
model does not preserve DNS header AD and CD flags; unreleased `main` preserves them.
Neither EDNS DO nor an upstream AD assertion implies local validation.
TLS configurations use `aws-lc-rs` by default.
Executor independence and complete DNSSEC validation remain in progress.
Breaking public API changes require a major release.

Unreleased `main` adds `NameServerPool`, a backend that selects among servers
through a `NameServerBalancer` (round-robin by default) and retries other
servers on timeout, transport or TLS errors. The selector and pool do not
require a runtime; the configured backends can still require one. Resolver
events identify the pool as one backend, not its individual servers.

Unreleased `main` also provides the `tls-ring` feature. Select it with
`default-features = false` and a TLS transport to use ring without AWS-LC.
WebPKI-root convenience constructors use the installed process provider or
fall back to the selected provider (AWS-LC if both are enabled). When
both providers are enabled, rustls's global default is ambiguous, so use
`builder_with_provider` rather than relying on `ClientConfig::builder()` or
`ServerConfig::builder()`.

Unreleased `main` offers `dnssec-sha2` for SHA-256 and SHA-384 DS matching and
`dnssec-ring` for DNSKEY signature verification (algorithms 5, 7, 8, 10, 13,
14 and 15) plus legacy SHA-1 DS matching (digest type 1). Algorithms 5/7 and
digest 1 are verification-only; there is no signing or DS-generation API.
`Rrsig::verify_at` includes the validity-period check. These helpers do not
authenticate the DS record or establish a chain of trust. The default-off
`dnssec-validation` feature exposes the anchor/configuration API and the
complete offline `dnssec::validator` over supplied evidence (Secure/Insecure/
Bogus/Indeterminate, positive and wildcard CNAME/DNAME, NSEC/NSEC3
NXDOMAIN/NODATA and opt-out, fixed caps and configurable per-validation budgets).
It does not yet discover records or wire validation, AD/CD/DO handling or cache
integration into the resolver, so full resolver validation is not claimed.
`Ds::verify_dnskey_rrset` checks a DNSKEY RRset against one DS record the
caller has already authenticated.
`dnssec::delegation::verify_ds_rrset` verifies signed child DS records using
a parent DNSKEY the caller has already authenticated.
`dnssec::delegation::DelegationProof` combines the DS and child DNSKEY
checks for one positive delegation; it does not verify the zone cut or build
a full trust chain. `verify_positive_chain` composes supplied positive steps
from a trusted DNSKEY; zone cuts and final DNS answers still need validation.
`PositiveAnswerProof` additionally checks one direct non-wildcard RRset.
It requires caller-verified zone cuts and does not validate negative answers,
wildcard proofs, alias chains, or cache lifetimes.
Unreleased NSEC helpers parse bitmaps and compare canonical name ranges.
`NodataProof` checks the narrow exact-owner signed NSEC case;
`InsecureDelegationProof` checks exact-owner NSEC unsigned delegation.
`ApexNxdomainProof` checks the restricted apex-closest-encloser NXDOMAIN case;
`EncloserNxdomainProof` supports an existing ancestor authenticated by NSEC;
`Nsec3NodataProof` handles restricted signed exact-name NODATA; general
`Nsec3NxdomainProof` checks supplied closest-encloser NXDOMAIN evidence.
`OptOutDelegationProof` checks opt-out evidence for a caller-established
delegation. General wildcard and complete response validation remain unimplemented.

`DirectAnchorBackend` can validate strict direct positive responses at one
explicitly trusted DNSKEY owner. It fails closed for other response shapes
and disables the shared resolver cache. `with_cache` optionally enables a
separate bounded cache for plain no-EDNS validated answers with signature TTL
limits and no stale serving; it does not discover keys or follow
delegations. Wrap the entire upstream pool and do not configure unvalidated
sibling backends when every response must be validated.

**Documentation:** [API reference](https://docs.rs/dns-lattice) •
[project](https://github.com/F000NKKK/dns-lattice) •
[architecture](https://github.com/F000NKKK/dns-lattice/blob/main/ARCHITECTURE.md) •
[changelog](https://github.com/F000NKKK/dns-lattice/blob/main/CHANGELOG.md)

## 📄 License

Licensed under the [Mozilla Public License 2.0](https://github.com/F000NKKK/dns-lattice/blob/main/LICENSE).
