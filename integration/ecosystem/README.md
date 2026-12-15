# Ecosystem composition smoke test

This is an isolated, unpublished consumer workspace. It compiles the DNS,
Net and Tunnel public facades together with a single exact published crates.io release of
Async Lattice (0.2.0) and exercises them without opening a native device or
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
identity for each Async provider and the Materia 0.2.0 foundations, checks
registry sources and versions, and retains exact Git checks for Net/Tunnel.
