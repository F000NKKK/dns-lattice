# DNS Lattice async coordination

This crate owns coalescing for in-flight DNS queries. Requests for the same key
join one leader and borrow a shared result. Cancellation abandons the flight,
wakes its followers and permits a retry. The crate uses Async Lattice
completion primitives and does not create threads or select an executor.

Persistent TCP and TLS DNS connections share a bounded native-runtime
multiplexer. It tracks on-wire transaction IDs, keeps cancelled IDs reserved
until late replies can be discarded, and wakes waiting callers when a
connection closes. Socket providers and runtime policy stay with callers.
