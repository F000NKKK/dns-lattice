# dns-lattice resolver benchmarks

An unpublished benchmark harness that measures dns-lattice next to
[hickory](https://github.com/hickory-dns/hickory-dns) 0.26.x on identical
inputs, in the same run and on the same machine.

This directory is a standalone Cargo workspace. It is not a member of the
repository's root workspace, is never published (`publish = false`), and is
not part of any published crate's archive or dependency graph, so hickory
never becomes a dependency of dns-lattice. Its `Cargo.lock` is not
committed; record the resolved versions (`cargo tree`) with any results you
publish.

## Status

The criterion micro-benchmarks and the loopback client benchmark are in
place: both libraries resolve against one library-neutral upstream over UDP,
TCP, DoT, DoH over HTTP/2, DoH over HTTP/3 and DoQ, with cold and
cache-hit scenarios. A forwarding-server benchmark is planned on top of the
same harness. For UDP, `--native-udp` switches the DNS Lattice contestant to
the native Async Lattice executor and Transport Lattice I/O. It selects only
UDP rows; the other transports still use the legacy benchmark paths.

## Requirements

- Rust 1.100 or newer (the dns-lattice MSRV).
- Any platform for the micro-benchmarks. No privileges and no network
  access are needed: everything runs in-process.
- Linux for the client benchmark's CPU and memory figures (they read
  `/proc`) and for `scripts/bench-resolver.sh run`. Everything binds to
  `127.0.0.1` on ephemeral ports and needs no privileges.

## Layout

| Path | Contents |
| --- | --- |
| `src/wire.rs` | Hand-written DNS query parsing and deterministic response building. It uses neither library under test, so it can serve as a neutral upstream and as identical codec input for both. |
| `src/fixture.rs` | A throwaway CA and leaf certificate (`dns.bench.test` and `127.0.0.1`), and the one TLS client configuration both libraries share. |
| `src/responder.rs`, `src/bin/responder.rs` | The loopback upstream: UDP, TCP, DoT (pipelined), DoH2, DoH3 and DoQ. Fixed reply latency, A, AAAA, TXT and NXDOMAIN-with-SOA answers, and per-transport counters (queries, connections, handshakes, resumed) served on a stats port. |
| `src/loadgen.rs` | The closed-loop load generator: each worker keeps one query in flight; warm-up, measurement and stop phases; an HDR histogram per run. |
| `src/dl.rs`, `src/hk.rs`, `src/bin/dl-client.rs`, `src/bin/hk-client.rs` | The two contestants behind one interface, and a client binary per library that prints one JSON result. |
| `src/metrics.rs`, `src/cli.rs` | Process CPU and memory from `/proc`; argument handling for the binaries. |
| `variants.tsv` | The client scenarios `scripts/bench-resolver.sh run` executes. |
| `tests/smoke.rs` | Loopback tests of the responder, both contestants, the load loop and the client binaries. |

The TCP/DoT responder flushes each framed answer, ensuring TLS does not leave
the final response buffered while a client waits for it.
| `benches/codec.rs` | Message decode and encode, dns-lattice and hickory-proto on the same bytes. |
| `benches/name.rs` | Name parsing, hashing (`HashMap` lookups) and case-insensitive equality, both libraries. |
| `benches/matcher.rs` | `DomainMatcher` and `SplitDnsPolicy` with 10, 1,000 and 100,000 rules (dns-lattice only). |
| `benches/cache.rs` | Resolver cache hits, single task and contended (dns-lattice); hickory's `ResponseCache` `update`/`get` driven directly. |
| `benches/fakeip.rs` | Fake IP forward and reverse hits, saturated replacement and snapshots. |
| `tests/wire.rs` | Wire-format tests, cross-checked against both libraries' decoders. |

## Micro-benchmarks

| Group | What is timed |
| --- | --- |
| `decode/<library>/<fixture>` | Bytes to an owned message. |
| `encode/<library>/<fixture>` | A decoded message back to bytes; `dns-lattice-into` reuses one buffer. |
| `name_parse/<library>/<short\|long>` | `Name::from_ascii` on `a.b` and on a 5-label, 59-character name. |
| `name_hash_lookup/<library>/<case>` | `HashMap<Name, u32>::get` over 1,000 names: hit with the same casing, hit with other casing, miss. |
| `name_eq/<library>` | `==` between names that differ only in case. |
| `domain_matcher/<rules>/<probe>` | `DomainMatcher::resolve`: exact hit, deep-suffix hit, wildcard hit, miss. |
| `split_dns_policy/<rules>/<probe>` | `SplitDnsPolicy::resolve_group` over the same rules. |
| `cache_hit/<entries>` | `Resolver::resolve` hits with 1, 1,024 and 100,000 cached entries, one task. |
| `cache_hit_contended/<keys>/<tasks>` | 1, 4 and 16 concurrent tasks on 4 worker threads, each on its own keys or all on one key. |
| `hickory_response_cache/<update\|get>/<concurrency>/<keys>` | hickory 0.26.3 `ResponseCache` used directly, no resolver: `update` replaces a warmed entry in a full 1,024-key cache, `get` hits one; 1/16/64/256 tasks. |

| `fakeip_recency/<forward_hit\\|reverse_hit>/<size>` | Rotate through all live mappings; exclude input name cloning from the forward-hit timing. |
| `fakeip_saturated/replace_lru/<size>` | Cycle N+1 names through N addresses (all misses), measuring replacement at full occupancy. |
| `fakeip_snapshot/capture/<size>` | Capture the caller-owned snapshot in LRU order. |

Fake IP sizes are 16, 256 and 4,096 live mappings. These benchmarks are
local to dns-lattice (no hickory equivalent). Run with
`scripts/bench-resolver.sh micro --bench fakeip`. Name construction and
pool population happen before timing; a one-day TTL excludes expiry work.
The benchmark measures elapsed time, not live heap bytes.

The codec fixtures are responses with an OPT record and compressed answer
owner names, as an upstream sends them: one A record, one AAAA record, ten A
records, a TXT record of about 1.1 KB, and NXDOMAIN with an SOA record.

Things to keep in mind when reading the numbers:

- **Encoded sizes differ.** dns-lattice writes names uncompressed and
  hickory compresses them, so the two encoders do not produce the same
  bytes. Encode throughput is reported against the input fixture length for
  both, and the actual encoded sizes are printed when the `codec` benchmark
  starts.
- **The cache is measured through the public API.** The resolver's cache is
  internal, so `cache_hit` times the whole `Resolver::resolve` hit path
  (routing, the cache lock and lookup, and the cloned response) against an
  in-process upstream that counts its calls. Each benchmark checks that the
  upstream was never called after warm-up, so every timed call is a hit.
- **hickory's cache hits belong to the loopback benchmark.** Its resolver
  cache cannot sit behind an in-process upstream, so its cache-hit numbers
  come from the loopback resolver `cache` scenarios. `cache.rs` also drives
  hickory's public `ResponseCache` directly, but those rows are not
  comparable with `cache_hit`: they measure the cache alone (no question
  extraction, routing or response cloning), and the `update` rows replace
  warmed keys, so they do not measure cold insertion or eviction either.
- **The rule sets are synthetic.** Rule `i` is `r<i>.bench.test`; a third
  of the rules are exact, a third suffix and a third wildcard. The probes
  are taken from the middle of the set.

## Client benchmark

`dl-client`, `dl-native-client` and `hk-client` run a closed loop (a fixed number of workers,
each with one query in flight) against the responder and print one JSON
document: queries, queries per second, latency percentiles (p50, p90, p95,
p99, p99.9, max), outcome counts, process CPU per 1,000 queries, resident
memory, and the responder's connection and handshake counts during the
measurement. The rate `stats.qps` counts all outcomes; `stats.valid_qps`
counts only verified answers over the same interval. Latency percentiles
include failures as well as successes. A run is marked `valid: false` (and the binary exits 1) if no
query completed, more than 0.1% of the queries failed, in a warm run the
upstream saw any query during the measurement, or in a cold run the
upstream saw fewer queries than the client completed (beyond a slack of
`--concurrency` in-flight queries at the window edges).
Invalid rows retain their measurements and error counts for diagnosis, but
are not valid comparable benchmark results and must not be used to claim a
throughput or latency advantage. For UDP it also reports the effective responder receive buffer,
which the OS may clamp. On Linux the fixture samples its own socket's queue
drop counter. A nonzero increase invalidates the run as responder saturation;
an unavailable counter is reported as null, not zero. Both contestants use the
same 1 MiB receive-buffer request by default. To reproduce the former setup,
pass `--udp-recv-buffer 0` to leave the system default unchanged. This adjusts
only the benchmark responder socket, not host network settings or the DNS
Lattice client.

For high-concurrency sweeps, `--names` limits the per-worker rotation
without changing the offered concurrency. With zero TTL, that rotation
still keeps every concurrent name distinct and every successful answer on
the wire. `--deadline-ms` applies a strict caller deadline to both
contestants, including time queued inside a resolver. It cancels the caller
future and records `outcomes.deadline` separately from `outcomes.timeout`
reported by the library. Either counts as one expired query; neither
includes errors such as a full queue. The library timeout remains 2 s
unless changed in the client. A saturation result may exceed the ordinary
0.1% validity limit; inspect the errors and the responder's queue counters
before attributing any threshold to a contestant.

The native UDP client runs the same load generator using a
`ThreadPool` with the same worker count as Hickory's runtime. One resolver
and cache are shared across its load workers; the resolver registers
all UDP sockets on one worker's reactor. This is a measurement of the
shipping native backend, **not** of UDP sockets sharded across reactors.
Hickory still runs on Tokio. The harness compiles the baseline and both
runtimes to drive the comparison; the native contestant does not start
Tokio or use the legacy DNS transport. Each JSON row identifies its runtime.

Scenarios (`variants.tsv`):

- **client-\<transport\>**: distinct names per worker, upstream TTL 0, so
  every query goes to the wire; concurrency 16 and 256.
- **mix**: AAAA, TXT (about 1.1 KB) and NXDOMAIN answers over UDP.
- **cache**: all workers share a small set of names that is resolved first
  and served with TTL 3600, so the measurement is answer-cache hits.

Fairness settings, identical for both libraries:

| Setting | Value |
| --- | --- |
| Resolver-level retries | None. DNS Lattice never retries a single backend; Hickory has `attempts = 0`. Hickory may still retransmit within a UDP exchange; the short timeout regression observes one send for one resolver attempt. |
| Library timeout | 2 s; the portion of the request covered by this setting depends on the library. Use a matching caller deadline for end-to-end comparisons. |
| EDNS(0) | On, 1232-byte payload, on every transport. |
| Stream concurrency limit | Hickory `max_active_requests = 256` for the TCP/TLS multiplexer; this does not set the UDP limit. Bounded request queues can reject bursts. |
| TLS | One client configuration (aws-lc-rs, default protocol versions, only the fixture CA trusted). |
| Answer cache | Each library's default. |
| hickory | `num_concurrent_reqs = 1`, no TCP retry on error, no 0x20 case randomization, hosts file off, one name server. |
| Responder | The same process and settings for both; one responder instance per client run. |

Connection model (read this before comparing encrypted-transport rows):
on TCP and DoT dns-lattice reuses and pipelines a small pool of connections
(by default up to 4, with 64 queries in flight on each), whereas hickory
pools and multiplexes connections of its own: one per concurrent worker with
16 workers in a loop. On DoH over HTTP/2 dns-lattice keeps one client and
multiplexes every query over a single connection. On DoQ it keeps a pool of
QUIC connections (by default up to 4, with 64 streams in flight on each) and
opens one stream per query, whereas hickory opens a connection per concurrent
worker. On DoH over HTTP/3 it keeps the same kind of pool of QUIC connections
and sends each query as its own request on them. The responder counters in
each result show the connection counts, so every pooled-transport row compares two
pooling designs, not only two codecs and runtimes. hickory's pooled connections
also have bounded request and write queues (32 slots). Bursty scheduling,
including after warm-up, can cause `busy` or `channel-full` outcomes even
in a closed-loop run at concurrency 256. These errors remain in the
reported outcomes and latency statistics; the harness neither retries nor
discards them. Compare failure counts as well as throughput and latency.

## Running

From the repository root:

```sh
# Build the responder and the two clients (release).
scripts/bench-resolver.sh build

# A short local pass over a few scenarios.
scripts/bench-resolver.sh run --variants client-udp-c16,client-dot-c16,cache --reps 1 --duration 2 --warmup 1

# Native DNS Lattice vs Hickory, both UDP cache modes, with no responder delay.
scripts/bench-resolver.sh run --native-udp --variants client-udp,cache \
  --latency-us 0 --reps 5 --duration 2 --warmup 1

# Everything, three repetitions, results kept under a directory.
scripts/bench-resolver.sh run --out target/bench-resolver/results/full
```

`run` writes `meta.json` (commit, toolchain, kernel, resolved versions)
and, per scenario and repetition, `dl.json`, `hk.json` and the responder's
final counters. It pins the clients and the responder to disjoint CPU
halves when `taskset` and at least four CPUs are available
(`--no-pin` disables that), and alternates which library runs first.

The micro-benchmarks:

```sh
# Every micro-benchmark, criterion's default timing.
scripts/bench-resolver.sh micro

# A quick pass, with the console log and criterion estimates kept.
scripts/bench-resolver.sh micro --warm-up 1 --measurement 2 --out target/bench-resolver/micro

# One benchmark, filtered to one group.
scripts/bench-resolver.sh micro --bench codec -- decode
```

Builds go to `target/bench-resolver` (override with `CARGO_TARGET_DIR`).
Plain `cargo` works too, from this directory or with
`--manifest-path bench/resolver/Cargo.toml`:

```sh
cargo test --manifest-path bench/resolver/Cargo.toml
cargo bench --manifest-path bench/resolver/Cargo.toml --bench matcher -- --noplot
```

### Before and after a change

Compare on the same machine, with nothing else running:

```sh
# On the base commit:
scripts/bench-resolver.sh micro --save-baseline before
# On the change:
scripts/bench-resolver.sh micro --baseline before
```

Criterion then reports the change against the saved baseline for every
benchmark.

## What a successful UDP result proves

Both clients must receive the expected owner, class and **exact** A, AAAA
or TXT payload; a record of the right type but the wrong value is a failure.
The regression fixture changes a valid A record's value and verifies that
both clients reject it as a benchmark answer. The UDP and TCP responders
share one port so both clients can recover from a valid truncated UDP
response by querying the same endpoint over TCP. A real loopback test covers
that transition in both clients. The throughput table is still only for
plain, untruncated UDP A responses; transport fallback and the failure cases
have correctness tests, not throughput claims. Neither contender has DNSSEC
validation enabled in this benchmark.

## Results

First native UDP run, 2026-12-14: Linux 6.18.64, AMD EPYC 9V74, Rust
1.100.0, Hickory 0.26.4 / Tokio 1.54.2, Async Lattice `2f34e00` and
Transport Lattice `7d5e0bf`. Release builds; client and responder CPUs pinned
to 0–3 and 4–8, respectively. Five paired runs per row, 1 s warm-up, 2 s
measurement, zero added upstream delay, one A record per answer. Values are
medians; p99 is measured in whole microseconds (minimum 1 µs).

| UDP | In flight | Native queries/s | Hickory queries/s | Native / Hickory p99 (µs) | Native / Hickory CPU ms per 1,000 |
|---|---:|---:|---:|---:|---:|
| Wire | 16 | 107,623 | 71,428 | 519 / 638 | 26.08 / 47.95 |
| Wire | 256 | 101,628 | 79,138 | 5,299 / 30,367 | 29.24 / 45.42 |
| Answer cache | 16 | 4,336,870 | 1,833,551 | 1 / 17 | 0.91 / 2.18 |
| Answer cache | 256 | 3,943,137 | 2,221,812 | 1 / 8 | 1.00 / 1.80 |

All 40 runs met the original validity checks, including zero upstream queries
in the cache measurements. The original check did not inspect the responder's
kernel queue. The native client had 31 timeouts in 985,609 wire
queries at concurrency 256; Hickory had zero in 775,698. Both had zero
failures in the other rows. These are localhost comparisons, not evidence
about other platforms, upstream latency, or other transports.

The follow-up reproduced the old setup six times at concurrency 256: Linux
recorded 118 receive-buffer drops on that responder socket (equal to the UDP
`RcvbufErrors` increments), and the native client recorded 81 timed queries
that expired. Not every drop counts as a timeout in the measured window,
which excludes warm-up. With the new socket setting, Linux reported an
effective buffer of 2 MiB. In five new paired runs (3 s each, otherwise
the same documented setup), there were **no responder queue drops or
timeouts** over 1,430,947 native and 1,103,094 Hickory wire queries. Median
results were 98,040 vs 74,140 queries/s, 6,415 vs 37,727 µs p99, and
30.39 vs 47.72 CPU ms per 1,000 queries, respectively. This addresses
the benchmark fixture, not DNS timeouts on arbitrary networks.

### Concurrent UDP saturation and caller deadlines

Same Linux host and library revisions as above. Four workers per client,
clients pinned to CPUs 0–3 and responder to 4–8. Distinct in-flight names
(eight names per worker), zero TTL and no added responder delay, 1 s warm-up,
4–5 s of measurement per side, and a requested 4 MiB responder socket buffer
(8 MiB effective). Percentages are the share of started queries that expired
at the library or caller deadline; the following samples had no socket-buffer
errors or immediate resolver errors. The test stops short of the host's
16,384-file-descriptor limit; do not extrapolate the 25% point.

| Caller deadline | Concurrent queries | DNS Lattice expired | Hickory expired |
|---|---:|---:|---:|
| 2 s | 2,048 | 0% | 0.82% |
| 2 s | 4,096 | 0% | 1.11% |
| 2 s | 8,192 | 0% | 2.90% |
| 2 s | 12,288 | 0% | 3.29% |
| 2 s | 15,000 | 0% (0 / 342,512) | 6.92% (22,483 / 324,800) |
| 100 ms | 2,048 | 0% | 21.22% |
| 100 ms | 3,072 | 0% | 29.63% |
| 100 ms | 4,096 | 0.05% | 37.94% |

No 25% threshold was measured at the 2 s deadline. At 100 ms the initial
sweep first exceeded 25% for Hickory on the 3,072-query step. The 100 ms
rows have a separate caller requirement; they must not be used to claim a
2 s timeout threshold.

An additional three pairs at 100 ms showed the threshold's variability.
At 2,560 concurrent queries Hickory exceeded 25% in two of three runs
(range 19.87%–26.73%, median 26.42%); DNS Lattice had no expired queries
in any of these three runs. Median on-time throughput was 78,048 vs 49,572
answers/s. At 3,072 concurrent queries all three Hickory runs exceeded 25%
(range 29.13%–30.30%, median 29.68%); the median for DNS Lattice was 0.30%.
At the 2 s limit and concurrency 15,000, on-time throughput was 68,449 vs
60,453 answers/s in the observed pair.

To repeat one load point, supply a custom row and specify the desired
caller deadline:

```sh
n=2560
printf 'udp-c%s	saturation	udp	a	cold	%s\n' "$n" "$n" > /tmp/dns-udp-load.tsv
scripts/bench-resolver.sh run --native-udp --variants-file /tmp/dns-udp-load.tsv \
  --names 8 --udp-recv-buffer 4194304 --latency-us 0 --deadline-ms 100 \
  --reps 3 --warmup 1 --duration 4
```

After tightening the answer check and aligning TCP fallback, three new
paired runs of the plain UDP A scenario at concurrency 256 had zero
incorrect answers, timeouts and responder queue drops (831,306 native and
634,369 Hickory queries). The medians were 89,520 vs 71,240 answers/s on
the same Linux host. The TCP fallback and exact-payload checks make this
comparison stronger; it still does not establish parity or speed for the
encrypted transports, DNSSEC, or other platforms.
