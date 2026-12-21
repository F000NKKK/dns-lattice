#!/usr/bin/env bash
# Verify standalone DoQ or its composition with the native DNS features.
# QUIC exchange tests inject scripted providers. This does not verify a native QUIC endpoint.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

usage() {
    echo "Usage: bash scripts/verify_lattice_doq.sh [--native ring|aws-lc [--http3]] [--graph-only [target]]" >&2
    exit 2
}

profile='standalone Lattice DoQ'
provider=
features=lattice-doq
if [[ ${1:-} == --native ]]; then
    provider=${2:-}
    case "$provider" in
        ring|aws-lc) ;;
        *) usage ;;
    esac
    shift 2
    features+=",native-transport,lattice-http2,dnssec-validation,lattice-tls-$provider"
    profile="combined native DNS ($provider)"
fi

http3=false
if [[ ${1:-} == --http3 ]]; then
    [[ -n "$provider" ]] || usage
    http3=true
    features+=",lattice-http3"
    profile+=" with DoH/3 adapter"
    shift
fi

args=(-p dns-lattice --no-default-features --features "$features")
graph_only=false
if [[ ${1:-} == --graph-only ]]; then
    graph_only=true
    shift
    if [[ $# -eq 1 ]]; then
        args+=(--target "$1")
        shift
    fi
fi
if [[ $# -ne 0 ]]; then
    usage
fi

deps=$(cargo tree "${args[@]}" -e normal,build --prefix none --format '{p}')
compat='^(tokio|tokio-macros|tokio-util|async-io|async-executor|async-std|smol|futures-rustls|hyper|hyper-rustls|hyper-util|quinn|quinn-proto|quinn-udp|h3|h3-quinn) v'
if grep -E "$compat" <<<"$deps"; then
    echo "Unexpected compatibility dependency in the $profile profile" >&2
    exit 1
fi
grep -Eq '^async-lattice v' <<<"$deps"
grep -Eq '^quic-lattice-platform v' <<<"$deps"
if [[ -n "$provider" ]]; then
    for crate in transport-lattice tls-lattice http-lattice-http2; do
        grep -Eq "^$crate v" <<<"$deps"
    done
    if [[ "$provider" == aws-lc ]]; then
        grep -Eq '^aws-lc-rs v' <<<"$deps"
        # DNSSEC still selects ring for signatures in this TLS profile.
        grep -Eq '^ring v' <<<"$deps"
    else
        grep -Eq '^ring v' <<<"$deps"
        if grep -E '^aws-lc-(rs|sys) v' <<<"$deps"; then
            echo "Unexpected AWS-LC dependency in the ring profile" >&2
            exit 1
        fi
    fi
fi
if [[ "$http3" == true ]]; then
    grep -Eq '^http-lattice-http3 v' <<<"$deps"
fi
echo "Production dependency graph verified: $profile"

if [[ "$graph_only" == false ]]; then
    discovered=$(cargo test --color never "${args[@]}" --lib lattice_doq -- --list)
    grep -Fxq 'upstream::lattice_doq::tests::connect_at_deadline_does_not_open_a_doq_stream: test' <<<"$discovered"
    grep -Fxq 'upstream::lattice_doq::tests::open_at_deadline_cancels_returned_halves_without_closing_shared_connection: test' <<<"$discovered"
    grep -Fxq 'upstream::lattice_doq::tests::short_ready_writes_yield_and_keep_the_original_frame_order: test' <<<"$discovered"
    grep -Fxq 'server::lattice_doq::tests::timing_out_a_partially_written_reply_does_not_close_the_connection: test' <<<"$discovered"
    grep -Fxq 'server::lattice_doq::tests::dropping_a_server_exchange_cancels_only_its_pending_resolution: test' <<<"$discovered"
    grep -Fxq 'server::lattice_doq::tests::completing_an_exchange_preserves_the_pending_admission_and_its_deadline: test' <<<"$discovered"
    grep -Fxq 'upstream::lattice_doq::tests::resolver_falls_back_after_a_doq_stream_timeout_and_reuses_primary: test' <<<"$discovered"
    grep -Fxq 'upstream::lattice_doq::tests::cancelling_a_doq_leader_promotes_its_follower_on_the_same_connection: test' <<<"$discovered"
    if [[ "$http3" == true ]]; then
        discovered=$(cargo test --color never "${args[@]}" --lib upstream::lattice_http3::tests -- --list)
        grep -Fxq 'upstream::lattice_http3::tests::public_backend_checks_dns_identity_for_http3_get_and_post: test' <<<"$discovered"
        grep -Fxq 'upstream::lattice_http3::tests::public_backend_closes_its_pending_http3_exchange_on_timeout_or_drop: test' <<<"$discovered"
    fi
    if [[ -n "$provider" ]]; then
        cargo test "${args[@]}" --all-targets
    else
        cargo test "${args[@]}" --lib lattice_doq
    fi
fi
