//! Fake IP pool recency, saturation and snapshot benchmarks.
//!
//! Names are constructed outside measured operations. The owned allocation
//! API requires a name; Criterion's setup clones it outside the timed section.
//! TTL is deliberately much longer than the run, so no expiry is measured.

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::Duration;

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use dns_lattice::{fakeip::FakeIpPool, model::Name};

const SIZES: [u32; 3] = [16, 256, 4096];
const BASE: u32 = 0xc612_0000;

fn names(count: u32) -> Vec<Name> {
    (0..count)
        .map(|index| Name::from_ascii(&format!("host-{index}.bench.test")).unwrap())
        .collect()
}

fn filled(size: u32, names: &[Name]) -> (FakeIpPool, Vec<Ipv4Addr>) {
    let pool = FakeIpPool::builder()
        .ttl(Duration::from_secs(86_400))
        .ipv4_range(Ipv4Addr::from(BASE), Ipv4Addr::from(BASE + size - 1))
        .build()
        .unwrap();
    let addresses = names
        .iter()
        .take(size as usize)
        .map(|name| pool.allocate_ipv4(name.clone()).unwrap())
        .collect();
    (pool, addresses)
}

fn recency(c: &mut Criterion) {
    let mut group = c.benchmark_group("fakeip_recency");
    for size in SIZES {
        let names = names(size);
        let (pool, addresses) = filled(size, &names);
        let mut index = 0;
        group.bench_function(BenchmarkId::new("reverse_hit", size), |b| {
            b.iter(|| {
                let address = addresses[index];
                index = (index + 1) % addresses.len();
                black_box(pool.lookup_ipv4(black_box(address)).unwrap())
            });
        });

        let mut index = 0;
        group.bench_function(BenchmarkId::new("forward_hit", size), |b| {
            b.iter_batched(
                || {
                    let name = names[index].clone();
                    index = (index + 1) % names.len();
                    name
                },
                |name| black_box(pool.allocate_ipv4(name).unwrap()),
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn saturated(c: &mut Criterion) {
    let mut group = c.benchmark_group("fakeip_saturated");
    for size in SIZES {
        let names = names(size + 1);
        let (pool, _) = filled(size, &names);
        let mut index = size as usize;
        group.bench_function(BenchmarkId::new("replace_lru", size), |b| {
            // N+1 names cycle through N addresses. Every request is a miss
            // and replaces exactly the least recently used live mapping.
            b.iter_batched(
                || {
                    let name = names[index].clone();
                    index = (index + 1) % names.len();
                    name
                },
                |name| black_box(pool.allocate_ipv4(name).unwrap()),
                BatchSize::SmallInput,
            );
        });
        assert_eq!(pool.snapshot().mappings.len(), size as usize);
    }
    group.finish();
}

fn snapshot(c: &mut Criterion) {
    let mut group = c.benchmark_group("fakeip_snapshot");
    for size in SIZES {
        let names = names(size);
        let (pool, _) = filled(size, &names);
        group.bench_function(BenchmarkId::new("capture", size), |b| {
            b.iter(|| black_box(pool.snapshot()));
        });
    }
    group.finish();
}

criterion_group!(benches, recency, saturated, snapshot);
criterion_main!(benches);
