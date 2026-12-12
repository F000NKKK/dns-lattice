# Ecosystem composition smoke test

This is an isolated, unpublished consumer workspace. It compiles the DNS,
Net and Tunnel public facades together with a single exact revision of
Async Lattice and exercises them without opening a native device or
mutating networking state.

Run:

```sh
cargo metadata --format-version 1 --manifest-path integration/ecosystem/Cargo.toml |
  python integration/ecosystem/verify_graph.py
cargo test --manifest-path integration/ecosystem/Cargo.toml
```

Linux requires `libmnl-dev` and `libnftnl-dev` for the Net Lattice facade.
Python 3.11+ is needed only for the dependency graph assertion. The
library workspace remains independent of this fixture. Update the pinned
Net, Tunnel and Async Lattice commits together when the common revision
changes, so all three consumers resolve the identical package identity.
