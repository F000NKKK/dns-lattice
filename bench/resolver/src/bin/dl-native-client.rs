//! DNS Lattice native UDP client for the loopback benchmark.

fn main() -> std::process::ExitCode {
    dns_lattice_bench_resolver::cli::native_udp_main()
}
