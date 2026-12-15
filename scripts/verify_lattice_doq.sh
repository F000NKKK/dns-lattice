#!/usr/bin/env bash
# Verify DoQ without the opt-in legacy QUIC stack. This does not open a
# production endpoint: the exchange tests inject a scripted QUIC provider.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

args=(-p dns-lattice --no-default-features --features lattice-doq)
graph_only=false
target=()
if [[ ${1:-} == --graph-only ]]; then
    graph_only=true
    shift
    if [[ $# -eq 1 ]]; then
        target=(--target "$1")
        shift
    fi
fi
if [[ $# -ne 0 ]]; then
    echo "Usage: bash scripts/verify_lattice_doq.sh [--graph-only [target]]" >&2
    exit 2
fi

deps=$(cargo tree "${args[@]}" "${target[@]}" -e normal,build --prefix none --format '{p}')
compat='^(tokio|tokio-macros|tokio-util|async-io|async-executor|async-std|smol|futures-rustls|hyper|hyper-rustls|hyper-util|quinn|quinn-proto|quinn-udp|h3|h3-quinn) v'
if grep -E "$compat" <<<"$deps"; then
    echo "Unexpected compatibility dependency in the standalone Lattice DoQ profile" >&2
    exit 1
fi
grep -Eq '^async-lattice v' <<<"$deps"
grep -Eq '^quic-lattice-platform v' <<<"$deps"
echo "Standalone Lattice DoQ production dependency graph verified"

if [[ "$graph_only" == false ]]; then
    discovered=$(cargo test --color never "${args[@]}" --lib lattice_doq -- --list)
    grep -Fxq 'upstream::lattice_doq::tests::short_ready_writes_yield_and_keep_the_original_frame_order: test' <<<"$discovered"
    grep -Fxq 'server::lattice_doq::tests::timing_out_a_partially_written_reply_does_not_close_the_connection: test' <<<"$discovered"
    cargo test "${args[@]}" --lib lattice_doq
fi
