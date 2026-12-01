//! Resolver cache hits through the public API (dns-lattice only).
//!
//! The answer cache is internal to `Resolver`, so it is measured through
//! `Resolver::resolve` with an in-process `UpstreamBackend` that answers
//! one A record with TTL 3600 and counts its calls. Every key is resolved
//! once before measuring; each benchmark then asserts that the backend was
//! not called again, so every timed resolution is a cache hit. The timings
//! include the resolver's whole hit path: question extraction, split-DNS
//! routing (one default group, no rules), the cache lock and lookup, and
//! the cloned response.
//!
//! - `cache_hit/<entries>`: one task on a current-thread runtime, rotating
//!   over up to 1,024 of `entries` pre-populated keys (1, 1,024 and
//!   100,000 entries).
//! - `cache_hit_contended/<keys>/<tasks>`: 1, 4 and 16 tasks on a 4-worker
//!   multi-thread runtime, all resolving at once against 1,024 entries;
//!   `distinct` gives every task its own key range, `identical` makes all
//!   tasks resolve the same key. The time per resolution is the wall time
//!   of the whole batch (including spawning the tasks) divided by the
//!   number of resolutions.
//!
//! - `hickory_response_cache/<operation>/<concurrency>/<keys>`:
//!   `hickory-resolver` 0.26.3's public `ResponseCache` driven directly
//!   (no resolver, no upstream): `update` and `get`, both over the same
//!   `CONTENDED_ENTRIES` (1,024) key set dns-lattice uses. Every key is
//!   warmed before the group starts and the cache is sized to hold all of
//!   them without eviction, so:
//!   - `update` re-inserts a key that is already present: it measures
//!     replacing a live entry in a full cache (lookup, value replacement,
//!     TTL bookkeeping), **not** a cold insert of a new key;
//!   - `get` reads a fully warmed, non-expired entry: it measures hits.
//!
//!   The key set and the response message are built by `hickory_query` and
//!   `hickory_answer` from the same `Mix::A.fqdn(...)` strings that the
//!   dns-lattice `query` helper uses. One task runs on a current-thread
//!   runtime at concurrency 1, and 16/64/256 tasks on a 256-worker
//!   multi-thread runtime otherwise, each task rotating over its own
//!   balanced, disjoint slice of the key set; the time per operation is the
//!   wall time of the batch divided by its number of operations.
//!
//! hickory's resolver cache cannot sit behind an in-process upstream, so
//! hickory's cache-*hit* end-to-end numbers still come from the loopback
//! resolver benchmark; the group above measures only the cache itself and
//! is not comparable with `cache_hit`/`cache_hit_contended` (different
//! operation: the dns-lattice entries also pay question extraction,
//! split-DNS routing and the cloned response). It is also not the DL-167
//! gate: that gate is evaluated on the loopback resolver `cache` rows.
//! There is no cold-insert row here: `update` never grows the cache, so
//! insertion cost, including eviction when a cache is over capacity, is
//! measured nowhere in this group.
//!
//! Run with `cargo bench --bench cache` from `bench/resolver`.

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use dns_lattice::cache::CacheConfig;
use dns_lattice::core::Result;
use dns_lattice::engine::Resolver;
use dns_lattice::model::{
    Class, Header, Message, Name, Opcode, Question, RData, Rcode, RecordType, ResourceRecord,
    SplitDnsPolicy, UpstreamGroupId,
};
use dns_lattice::upstream::UpstreamBackend;
use dns_lattice_bench_resolver::wire::Mix;
use hickory_resolver::proto::op::{Message as HkMessage, MessageType, OpCode as HkOpCode, Query};
use hickory_resolver::proto::rr::rdata::A as HkA;
use hickory_resolver::proto::rr::{
    Name as HkName, RData as HkRData, Record as HkRecord, RecordType as HkRecordType,
};
use hickory_resolver::{ResponseCache, TtlConfig};
use tokio::runtime::{Builder, Runtime};

/// Keys a single-task benchmark rotates over.
const ROTATION: usize = 1_024;
/// Pre-populated entries of the contention benchmarks.
const CONTENDED_ENTRIES: usize = 1_024;
const WORKERS: usize = 4;
/// Byte budget of the resolver cache built by [`warmed`].
///
/// The warmed benchmarks assert that *every* post-warm-up resolution is a
/// cache hit, so the store must hold all `entries` keys: any eviction turns
/// a timed resolution into an upstream call. The default 16 MiB does not
/// hold the 100,000 `cache_hit` entries, so `warmed` asks for a budget that
/// does. The warmed entries are tiny (one-question key, one-A-record answer,
/// well under a kilobyte each), so 512 MiB leaves the whole 100,000-key set
/// roughly an order of magnitude of headroom; the exact number does not
/// affect the measured hit path, only whether an entry survives.
const WARM_BUDGET_BYTES: usize = 512 * 1024 * 1024;

/// Answers every query with one A record (TTL 3600) and counts its calls.
struct CountingBackend {
    calls: Arc<AtomicU64>,
}

#[async_trait]
impl UpstreamBackend for CountingBackend {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let question = &query.questions[0];
        Ok(Message {
            header: Header {
                qr: true,
                recursion_available: true,
                authenticated_data: false,
                checking_disabled: false,
                rcode: Rcode::NoError,
                ..query.header
            },
            questions: query.questions.clone(),
            answers: vec![ResourceRecord {
                name: question.name.clone(),
                rtype: RecordType::A,
                class: Class::In,
                ttl: 3600,
                rdata: RData::A([192, 0, 2, 1].into()),
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }
}

fn query(index: usize) -> Message {
    let name = Name::from_ascii(&Mix::A.fqdn(0, index as u32)).unwrap();
    Message {
        header: Header {
            id: index as u16,
            qr: false,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            authenticated_data: false,
            checking_disabled: false,
            rcode: Rcode::NoError,
        },
        questions: vec![Question {
            name,
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

/// A resolver whose cache holds `entries` keys, the queries for them, and
/// the backend call counter (equal to `entries` after warming).
fn warmed(runtime: &Runtime, entries: usize) -> (Arc<Resolver>, Arc<Vec<Message>>, Arc<AtomicU64>) {
    let calls = Arc::new(AtomicU64::new(0));
    let group = UpstreamGroupId::new("default");
    let resolver = Resolver::builder(
        SplitDnsPolicy::builder()
            .default_group(group.clone())
            .build(),
    )
    .backend(
        group,
        CountingBackend {
            calls: Arc::clone(&calls),
        },
    )
    // The store must hold every warmed key, or an eviction would force an
    // upstream call mid-benchmark; see `WARM_BUDGET_BYTES`. Only the budget
    // changes: the default TTLs and sharding keep the usual hit path.
    .cache(CacheConfig::new().max_bytes(WARM_BUDGET_BYTES))
    .build();
    let queries: Vec<Message> = (0..entries).map(query).collect();
    runtime.block_on(async {
        for query in &queries {
            resolver.resolve(query).await.unwrap();
        }
    });
    assert_eq!(calls.load(Ordering::Relaxed), entries as u64);
    (Arc::new(resolver), Arc::new(queries), calls)
}

fn assert_all_hits(calls: &AtomicU64, entries: usize) {
    assert_eq!(
        calls.load(Ordering::Relaxed),
        entries as u64,
        "the upstream was called after warm-up: not every resolution was a cache hit"
    );
}

fn single_task(c: &mut Criterion) {
    let runtime = Builder::new_current_thread().build().unwrap();
    let mut group = c.benchmark_group("cache_hit");
    group.throughput(Throughput::Elements(1));
    for entries in [1, 1_024, 100_000] {
        let (resolver, queries, calls) = warmed(&runtime, entries);
        let rotation = &queries[..entries.min(ROTATION)];
        let resolver = &*resolver;
        group.bench_function(BenchmarkId::from_parameter(entries), |b| {
            let mut next = 0;
            b.to_async(&runtime).iter(|| {
                let query = &rotation[next % rotation.len()];
                next += 1;
                resolver.resolve(black_box(query))
            })
        });
        assert_all_hits(&calls, entries);
    }
    group.finish();
}

fn contended(c: &mut Criterion) {
    let runtime = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .build()
        .unwrap();
    let (resolver, queries, calls) = warmed(&runtime, CONTENDED_ENTRIES);
    let mut group = c.benchmark_group("cache_hit_contended");
    group.throughput(Throughput::Elements(1));
    for keys in ["distinct", "identical"] {
        for tasks in [1usize, 4, 16] {
            group.bench_function(BenchmarkId::new(keys, tasks), |b| {
                b.iter_custom(|iters| {
                    if iters == 0 {
                        return Duration::ZERO;
                    }
                    let per_task = iters.div_ceil(tasks as u64);
                    let stride = CONTENDED_ENTRIES / tasks;
                    let start = Instant::now();
                    runtime.block_on(async {
                        let handles: Vec<_> = (0..tasks)
                            .map(|task| {
                                let resolver = Arc::clone(&resolver);
                                let queries = Arc::clone(&queries);
                                tokio::spawn(async move {
                                    for i in 0..per_task as usize {
                                        let index = match keys {
                                            "distinct" => task * stride + i % stride,
                                            _ => 0,
                                        };
                                        black_box(resolver.resolve(&queries[index]).await.unwrap());
                                    }
                                })
                            })
                            .collect();
                        for handle in handles {
                            handle.await.unwrap();
                        }
                    });
                    let elapsed = start.elapsed();
                    // Scale to exactly `iters` resolutions.
                    let done = per_task * tasks as u64;
                    Duration::from_secs_f64(elapsed.as_secs_f64() * iters as f64 / done as f64)
                })
            });
        }
    }
    group.finish();
    assert_all_hits(&calls, CONTENDED_ENTRIES);
}

/// Worker threads of the hickory concurrency runs: one per task at the
/// highest concurrency, so the tasks do not queue on the runtime.
const HICKORY_WORKERS: usize = 256;
/// Concurrencies of the hickory group: tasks spawned on the runtime.
const HICKORY_CONCURRENCY: [usize; 4] = [1, 16, 64, 256];
/// The hickory versions this group is measuring; printed at start-up so a
/// run is traceable without a committed lockfile.
const HICKORY_VERSION: &str = "hickory-resolver 0.26.3 / hickory-proto 0.26.3";

/// The name of key `index`: the same `Mix::A.fqdn(0, index)` string [`query`]
/// parses, so the hickory key set is identical to the dns-lattice one.
fn hickory_name(index: usize) -> HkName {
    HkName::from_ascii(Mix::A.fqdn(0, index as u32)).expect("bench name is valid ASCII")
}

/// The response the dns-lattice `CountingBackend` returns for `query:
/// A, IN, TTL 3600` built directly as a hickory message.
fn hickory_answer(index: usize) -> HkMessage {
    let mut response = HkMessage::new(index as u16, MessageType::Response, HkOpCode::Query);
    response.add_answer(HkRecord::from_rdata(
        hickory_name(index),
        3600,
        HkRData::A(HkA::new(192, 0, 2, 1)),
    ));
    response
}

/// The hickory key for `index`: the same `A, IN` question as [`query`].
fn hickory_query(index: usize) -> Query {
    Query::query(hickory_name(index), HkRecordType::A)
}

/// A cache holding `entries` distinct warmed keys, plus the queries for
/// them. All keys are present before any benchmark runs, so the
/// `update` rows replace live entries and the `get` rows hit.
fn hickory_warmed(entries: usize) -> (Arc<ResponseCache>, Arc<Vec<Query>>) {
    let cache = ResponseCache::new(entries as u64, TtlConfig::default());
    let now = Instant::now();
    let queries: Vec<_> = (0..entries).map(hickory_query).collect();
    for (index, query) in queries.iter().enumerate() {
        cache.insert(query.clone(), Ok(hickory_answer(index)), now);
    }
    for query in &queries {
        assert!(
            cache.get(query, now).is_some(),
            "a warmed hickory key was not a hit: bad key set or expired entry"
        );
    }
    (Arc::new(cache), Arc::new(queries))
}

/// The `task`-th range of `len` distinct keys: contiguous, disjoint and
/// balanced (one extra key for the first `len % tasks` tasks), so every task
/// touches its own keys and all `[0, len)` are covered.
fn hickory_keys(task: usize, tasks: usize, len: usize) -> std::ops::Range<usize> {
    let base = len / tasks;
    let extra = len % tasks;
    let start = task * base + task.min(extra);
    start..start + base + usize::from(task < extra)
}

/// Runs `operation` on `tasks` spawned tasks and returns the wall time of
/// `iters` operations, scaled from the operations actually performed. The
/// cache API is synchronous, so `operation` receives the key index it should
/// touch; the runtime only gives the tasks threads (a current-thread one at
/// concurrency 1).
fn hickory_batch(
    runtime: &Runtime,
    tasks: usize,
    iters: u64,
    operation: impl Fn(usize) + Send + Sync + 'static,
) -> Duration {
    if iters == 0 || tasks == 0 {
        return Duration::ZERO;
    }
    let per_task = iters.div_ceil(tasks as u64);
    let operation = Arc::new(operation);
    let start = Instant::now();
    let mut done = 0u64;
    runtime.block_on(async {
        let mut handles = Vec::with_capacity(tasks);
        for task in 0..tasks {
            let operation = Arc::clone(&operation);
            let keys = hickory_keys(task, tasks, CONTENDED_ENTRIES);
            done += per_task;
            handles.push(tokio::spawn(async move {
                let mut index = keys.start;
                for _ in 0..per_task {
                    operation(index);
                    index += 1;
                    if index == keys.end {
                        index = keys.start;
                    }
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
    });
    let elapsed = start.elapsed();
    if done == 0 {
        return Duration::ZERO;
    }
    // Scale to exactly `iters` operations.
    Duration::from_secs_f64(elapsed.as_secs_f64() * iters as f64 / done as f64)
}

fn hickory_response_cache(c: &mut Criterion) {
    eprintln!("hickory_response_cache: measured against {HICKORY_VERSION}");
    let single = Builder::new_current_thread().build().unwrap();
    let multi = Builder::new_multi_thread()
        .worker_threads(HICKORY_WORKERS)
        .build()
        .unwrap();
    let (cache, queries) = hickory_warmed(CONTENDED_ENTRIES);
    let mut group = c.benchmark_group("hickory_response_cache");
    group.throughput(Throughput::Elements(1));
    for tasks in HICKORY_CONCURRENCY {
        let runtime = if tasks == 1 { &single } else { &multi };
        let cache_update = Arc::clone(&cache);
        let cache_get = Arc::clone(&cache);
        let queries_update = Arc::clone(&queries);
        let queries_get = Arc::clone(&queries);
        group.bench_function(
            BenchmarkId::new(format!("update/{tasks}"), CONTENDED_ENTRIES),
            |b| {
                b.iter_custom(|iters| {
                    // `iter_custom` takes an `FnMut`, so clone for this run
                    // instead of moving the captured handles.
                    let (cache, queries) = (cache_update.clone(), queries_update.clone());
                    hickory_batch(runtime, tasks, iters, move |index| {
                        // Every key was warmed before the group started and
                        // the cache holds all of them, so this insert
                        // *replaces* an existing entry. It measures the
                        // update/replace path on a full cache, not a cold
                        // insert of a new key (that would grow the cache and,
                        // over capacity, evict). The response is hoisted, and
                        // `now` is read per operation so a long run cannot
                        // expire an entry into a later `get`.
                        // `insert` returns `()` and mutates the shared cache,
                        // so the call itself cannot be optimized out.
                        let _: () = cache.insert(
                            queries[index].clone(),
                            Ok(hickory_answer(index)),
                            Instant::now(),
                        );
                    })
                })
            },
        );
        group.bench_function(
            BenchmarkId::new(format!("get/{tasks}"), CONTENDED_ENTRIES),
            |b| {
                b.iter_custom(|iters| {
                    let (cache, queries) = (cache_get.clone(), queries_get.clone());
                    hickory_batch(runtime, tasks, iters, move |index| {
                        // A warmed, non-expired key: measures a cache hit.
                        black_box(cache.get(&queries[index], Instant::now()));
                    })
                })
            },
        );
    }
    group.finish();
}

criterion_group!(benches, single_task, contended, hickory_response_cache);
criterion_main!(benches);
