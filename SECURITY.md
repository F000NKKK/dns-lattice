# Security Policy

## Supported Versions

DNS Lattice's crates (`dns-lattice`, `dns-lattice-model`, `dns-lattice-core`)
reached their first stable release, `1.0.0`, published on crates.io. The
public API is now frozen and follows ordinary SemVer within the `1.x` line.

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅ |
| 0.x     | ❌ |

Security fixes target the latest supported `1.x` release.

## Reporting a Vulnerability

If you discover a security vulnerability in DNS Lattice, please **do not** open a
public GitHub issue.

Instead, report it privately using
[GitHub's private vulnerability reporting](https://github.com/F000NKKK/dns-lattice/security/advisories/new)
feature for this repository.

Please include as much of the following information as possible:

- A description of the vulnerability and its potential impact
- Steps to reproduce the issue
- Affected versions or commits, if known
- Any suggested mitigations

We will make a best effort to acknowledge reports promptly and to keep you
informed as the issue is investigated and resolved.

## Resolver cache memory bound

The resolver's answer cache limits its estimated entry cost when clients ask
for many distinct names (for example random-subdomain queries). By default it
accounts for at most 16 MiB, an estimate of the heap its
entries occupy rather than an allocator-exact figure. The limit is enforced
on every insert, not by a background cleaner that could be outrun: each of
the cache's shards owns an equal share of the limit and evicts, one entry at
a time, until it is back within that share. Expired entries go first, then
entries that were never reused. Reuse gives entries additional chances to
remain in the cache; it does not guarantee their retention. An answer
larger than an eighth of a shard's share is returned to the client but never
stored, and the cache is never flushed as a whole to make room. Cache keys
are hashed with a per-resolver random key and compared in full on every hit,
so crafted names cannot force collisions or make a hit return another
question's answer.

`ResolverBuilder::cache` with `CacheConfig` changes the bound
(`max_bytes`), the shard count (`shards`) and the TTL limits
(`positive_ttl`, `negative_ttl`, `negative_ttl_without_soa`);
`CacheConfig::disabled()` keeps no answers. Size the bound for the host: the
bound is an estimate for cached entries only, not a bound on process memory,
in-flight queries, connections or the inbound server's own buffers.
Concurrent identical misses are merged into
one upstream query (`CacheConfig::coalesce`, on by default), so a burst of
identical misses sends one query upstream rather than one each; this also
narrows the window in which an off-path attacker can race one outstanding
query. A query carrying an EDNS Client Subnet option or any EDNS option other
than NSID, COOKIE, TCP keepalive and Padding bypasses the cache and
coalescing, so a client-specific answer is never shared between clients.
`Resolver::clear_cache`, `purge` and `purge_subtree` drop suspect or outdated
answers on demand, and `Resolver::cache_stats` reports the cache's size and
eviction counters so an operator can watch its pressure.

Cache prefetch (`CacheConfig::prefetch`) is off by default; with it, a hit on
a popular entry close to its expiry starts one background upstream query per
entry, at most 256 at a time, each sharing the in-flight registry so it never
duplicates a query already running, and aborted when the resolver is dropped.
It adds upstream traffic of at most one query per stored entry lifetime, so
size `min_hits` and the threshold with the upstream's rate limits in mind.

Serve-stale (`CacheConfig::serve_stale`) and failure caching
(`CacheConfig::failure_cache`) are off by default. Serve-stale changes the
answer contract: a client can receive data older than its TTL (at most
`max_stale`, seven days at the most) with a 30 s TTL and, for EDNS clients,
Extended DNS Error 3, so enable it only where availability outranks freshness.
Retained answers and remembered failures count against the cache's byte
bound, and neither adds upstream load: a failed refresh opens a recheck
window, and queries arriving during a refresh share it, so a dead upstream
sees at most one call per stale name rather than one per client. Failure
caching bounds repeat queries to a failing name to one call per backoff (1 to
300 s) and is keyed like any answer, so a failure on one name never affects
another; a flush drops remembered failures. The serve-stale client timeout
spawns a task per handed-over refresh, bounded by the same limit of 256 as
prefetch and aborted when the resolver is dropped.

## Scope

The supported `1.x` release surface includes the hand-rolled DNS message model
(`dns-lattice-model`'s `message`/`record` modules), deterministic domain
matcher and split-DNS policy types, the shared `dns-lattice-core` error
boundary, resolver/cache, UDP/TCP/DoT/DoH/DoQ upstream transports and inbound
listeners, Fake IP allocation/reverse lookup/TTL/snapshot behavior, dynamic
route-selection hooks, and structured resolver observability.

Reports involving any of the following are in scope:

- decode panics, infinite loops, compression-pointer loops, or excessive
  resource consumption on malformed DNS wire input;
- incorrect matcher precedence or route selection that can send a query to an
  unintended upstream group;
- cache poisoning, cache identity violations, or unbounded cache/resource
  consumption;
- transport, TLS, HTTP, or QUIC behavior that violates the documented error
  boundary or request/response validation rules;
- malformed DoH/DoH3 request handling or listener failures that can crash,
  hang, or bypass the resolver policy;
- an inbound UDP answer larger than the documented limit (512 bytes for a
  client without EDNS(0), otherwise the smaller of the client's advertised
  payload size raised to at least 512 and the configured server maximum), which would increase
  reflection amplification; operators who want the smallest UDP answers can
  set the server maximum to 512;
- Fake IP allocation, eviction, reverse lookup, snapshot restoration, or
  TTL/expiry behavior that can corrupt mappings or consume resources without
  bound;
- a Fake IP address-hint leak through HTTPS/SVCB answers, i.e. a way to make
  an enabled `ResolverBuilder::fake_ip_https_svcb_nodata` configuration return
  a real `ipv4hint`/`ipv6hint` (or a route-hook, cache, or upstream interaction)
  for a policy-matched name. The protection is an explicit opt-in, default-off
  policy and only covers policy-matched IN HTTPS/SVCB names;
- route-hook behavior that leaks a query through unintended static fallback,
  shares cache entries across effective groups, bypasses terminal Fake IP
  handling, fails cancellation isolation, or enables same-resolver re-entry;
- observability sink behavior that can mutate resolver authority/state, escape
  its documented panic isolation, or unexpectedly retain privileged runtime
  handles/client transport metadata.

Reports about OS-level DNS configuration mutation, TUN/TAP packet forwarding,
or rule-language compilation belong to the sibling Lattice components that
own those responsibilities rather than DNS Lattice itself.
