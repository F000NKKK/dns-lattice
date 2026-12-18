# Ecosystem composition smoke test

This is an isolated, unpublished consumer workspace. It compiles the DNS,
Net and Tunnel public facades together with a single exact published crates.io release of
Async Lattice (0.5.0) and exercises them without opening a native device or
mutating networking state. It uses Async Lattice’s native runtime for DNS
and the runtime-neutral Tunnel packet adapters directly. The graph check
rejects Tokio, async-io and other external runtimes. Tests exercise native Net event delivery,
blocking Net watcher forwarding and shutdown, and native and blocking Tunnel
streams with a one-slot pool. The adapter tests use bounded polling deadlines
so a lost wake fails the test instead of hanging indefinitely. The shared
waiter registry is exercised by releasing a packet while the native stream
is waiting for its only slot.

Run:

```sh
python integration/ecosystem/verify_graph.py --self-test
cargo metadata --format-version 1 --manifest-path integration/ecosystem/Cargo.toml |
  python integration/ecosystem/verify_graph.py
cargo test --manifest-path integration/ecosystem/Cargo.toml
```

Linux requires `libmnl-dev` and `libnftnl-dev` for the Net Lattice facade.
Python 3.11+ is needed only for the dependency graph assertion. The
library workspace remains independent of this fixture. Coordinate the exact registry Async version with Net and Tunnel Git revisions
(including the direct adapter dev-dependency pins). The verifier requires one
identity for each Async provider, Materia 0.5.0 and Cap Potentia 0.1.0,
checks registry sources and versions, and retains exact Git checks for
Net/Tunnel and shared protocol component revisions. The composition test
uses the canonical Cap Potentia provider trait for separate Net and Tunnel
domain sets.

## Cross-layer packet storage

The `packet_ownership` test borrows one Mem Materia slot, encodes a DNS
response directly into its application range, and moves the original
`Buffer` owner into canonical `EthernetFrame` and `IpPacket` envelopes. Each
transition narrows the visible range with `Buffer::retain`; UDP and DNS
borrow their wire views without copying. It asserts the original allocation,
every payload and RDATA address, final DNS range and slot exhaustion until
owner release. A separate malformed-IPv4 test checks recovery of the original
owner and slot reuse after rejection.
This is a structural in-memory fixture, not a raw-socket/kernel zero-copy
test: checksums, fragment reassembly, actual device I/O and cryptographic
record transformations remain outside its scope.
