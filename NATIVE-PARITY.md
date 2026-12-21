# Native DNS parity gates

First reproduce the behavior of [DNS Lattice 1.2.0](https://github.com/F000NKKK/dns-lattice/tree/dns-lattice-v1.2.0)
(`153cc1d`) using Async, Transport, TLS, HTTP and QUIC Lattice. Feature names
or types may change with 2.0; user-visible behavior and normal error handling
must not disappear. Then complete DNSSEC and close the remaining Hickory
resolver and server gaps. Performance comparisons do not substitute for either
gate.

| 1.2 behavior | Native implementation | Open acceptance work |
|---|---|---|
| DNS wire codec; split DNS; TTL/negative cache; bounded shards; ordered failover; Fake IP (A/AAAA/PTR); dynamic route hook; observability | Shared resolver and model | Run the equivalent fixtures against the 1.2 baseline and the native profile; audit defaults, expiry, cancellation and hook ordering. |
| UDP upstream and listener, EDNS limits and TCP fallback | Async + Transport Lattice | Preserve EDNS fallback, extended response codes, peer/ID/question checks and listener lifecycle. Verify each on Linux, Windows and macOS. |
| TCP upstream and listener | Native framing and pipelined pool | Loopback fixtures cover replies out of order and reuse after a cancelled query's late reply. Extend admission, cancellation and listener lifecycle checks through the public resolver/server entry points. |
| DoT upstream and listener | TLS Lattice client/server and bounded sessions | Verify certificate failures, deadlines, pool reuse, concurrent handshakes and separate Ring/AWS-LC profiles. |
| DoH over HTTP/1.1 upstream and listener | Native GET/POST client and TLS listener via the shared HTTP Lattice HTTP/1.1 codec; one authenticated connection covers GET, POST and HTTP policy errors | Verify admission, deadlines and shutdown on all native platforms; compare malformed HTTP behavior against 1.2. |
| DoH over HTTP/2 upstream and listener | Native GET/POST client and TLS listener via HTTP Lattice, with required h2 ALPN. One-shot client and default listener; opt-in sequential listener bounded by count and a single connection deadline. | Add client reuse and multiplexing. Verify deadlines, bounded bodies, and cancellation on each native platform. |
| DoH over HTTP/3, upstream and listener | Opt-in `lattice-http3` exposes the public DoH client adapter over a caller-provided HTTP/3/QUIC endpoint. Scripted streams exercise the real framing and DNS backend. | Supply a production QUIC endpoint, wire the listener, and verify authenticated live interoperability. Neither the scripted test nor the standalone QUIC transport fixture closes this gate. |
| DoQ, upstream and listener | `lattice-doq`: one client exchange per query over injected QUIC Lattice; the server can drive a bounded concurrent session with `RequestHandler::serve_lattice_doq_session`, and the resolver can reuse an authenticated connection through `LatticeDoqOnConnection`; scripted tests cover concurrent streams and deadlines during partial reads and writes | Wire an authenticated native socket endpoint, add client connection pooling and listener admission, and verify live interoperability. |
| Integrated inbound server | Native UDP and TCP share a handler; stopping UDP drops its pending query without closing TCP. Native DoT and each of DoH/1.1 and DoH/2 can share a resolver: stopping DoT drops only its pending query, while DoH still serves both cached and fresh answers. | Verify mixed secure-listener admission, timeouts, failure isolation and simultaneous shutdown on all platforms. |

## QUIC loopback evidence

At the pinned [QUIC Lattice revision](https://github.com/F000NKKK/quic-lattice/tree/01c276c8e3ec40ab607af37a6397d97687757597/integration/http3-loopback),
the [Ring CI fixture](https://github.com/F000NKKK/quic-lattice/actions/runs/50228556398)
exchanged DNS on native UDP loopback with authenticated TLS 1.3 on Linux,
Windows and macOS. Its HTTP/3 POST fixture negotiates `h3` and verifies the
reply after out-of-order delivery of the request. Its DoQ fixture negotiates
`doq` and verifies that two zero-ID exchanges complete independently,
including receive-slot backpressure and separate FINs.

These fixtures drive transport primitives explicitly. They do not provide the
production QUIC endpoint, listener admission or connection pool. To close the
gate, exercise the public DoH/3 client and listener on such an endpoint and
verify request and response identity, TLS rejection,
deadlines, cancellation, and resource release over native sockets, and then
verify interoperability. Do not treat the fixtures as comparable Hickory
benchmarks.

## Native protocol checks

The standalone `lattice-http3` CI step checks the normal/build dependency
graph, requires its DNS identity and cancellation tests to be discovered, and
runs the injected-provider cases. It does not launch a QUIC listener or
establish native DoH/3 interoperability.

Native DoH accepts exactly one DNS wire message per HTTP exchange
([RFC 8484 §6](https://www.rfc-editor.org/rfc/rfc8484.html#section-6)).
Authenticated HTTP/1.1 GET and POST fixtures reject trailing bytes with
HTTP 400. A sequential HTTP/2 session still serves a valid request after
rejecting the malformed stream with HTTP 400. The client also rejects trailing
bytes in DNS responses as an upstream transport failure without returning the
decoded prefix.
Native HTTP/1.1 tests reuse the TLS connection after the rejected reply;
HTTP/2 fixtures verify a subsequent valid one-shot exchange.

Both sides of the DoQ stream reject a nonzero DNS ID once the length
prefix and ID are available, without waiting for the payload or FIN.
A valid-looking frame still requires the complete payload and FIN before
delivery. The scripted tests cover fragmentation across reads and confirm
that an invalid inbound ID never reaches the resolver.
When the application cancels the caller leading a deduplicated query,
`cancelling_a_doq_leader_promotes_its_follower_on_the_same_connection`
checks that the waiting caller is woken and uses a new stream on the same
connection. Only the abandoned receive half is stopped; no timer is advanced
and the waiting caller gets its own DNS ID. This is a scripted provider test,
not a native QUIC interoperability test.

The DoQ session keeps the same pending stream admission and deadline while
an earlier exchange completes. A scripted connection checks that the
provider observes only one attempt and that it can either succeed or time
out at the original deadline, without closing the shared connection.

The DoQ client checks its original deadline before opening a stream and
again before inspecting the returned stream halves. When a provider returns
on the deadline, a late one-shot connection opens no stream, and a late
stream is cancelled without closing the caller's shared connection. Scripted
providers make both boundaries deterministic without requiring a network
endpoint.

On the server side, `dropping_a_server_exchange_cancels_only_its_pending_resolution`
drops an accepted exchange while its upstream lookup is pending. The lookup
is dropped once and only its unsent reply half is reset. A second accepted
stream is answered before cancellation and a third is answered afterward on
the same scripted connection. This does not cover listener-level shutdown.

Run the native DoT and DoH/2 loopback suites separately with
`native-transport,lattice-http2,lattice-tls-ring` and
`native-transport,lattice-http2,lattice-tls-aws-lc`. Enabling both providers
at once is not a substitute: shared fixtures choose Ring when both features
are present, whereas the AWS-LC-only profile supplies AWS-LC explicitly to
both Rustls endpoints. The profiles cover client connection reuse for DoT
and an opt-in listener handling two successive DNS messages on distinct
HTTP/2 streams over a single authenticated TLS connection.

Upstream DoT verifies the 1.2 distinction between a transport closure
before authentication and an untrusted certificate. The native sequential
backend and pipelined opener both return a transport error for the first
case and a TLS error for the second. The loopback peer reads the client's
first handshake write before closing; the certificate fixture uses the
correct hostname and an independent trust root. This covers the legacy
`dot_backend_returns_transport_when_peer_closes_before_tls` and
`dot_backend_returns_tls_error_on_untrusted_certificate` assertions.

The native sequential DoT client also has a loopback test for each of
cancellation and connection-deadline expiry during authentication. The
peer reads the ClientHello but leaves its writer open and sends nothing.
Both tests require client-initiated EOF and a fresh authenticated request
through the same one-slot pool. The deadline fixture advances only the
injected clock, and the cancellation fixture expires no timer.

The shared native DoH listener checks its handshake budget before inspecting
ALPN. A scripted TLS session completing exactly at the deadline is dropped
without inspecting ALPN or attempting an orderly TLS close. If the handshake
is timely, an unexpected ALPN still triggers the usual TLS close. The
boundary test controls the clock; it is not a native handshake timing sample.

Native DoH over HTTP/1.1 (direct and pooled) and HTTP/2 preserves the
difference between an untrusted peer certificate and transport closure
before authentication. The loopback fixture uses a same-host certificate
and an independent trust root; the closure peer reads the first TLS write
before closing. The TLS provider carries a typed cause through the HTTP
layer without a backend dependency in the DNS classification logic.

The native pooled DoH/1.1 client tests cancellation and timeout after a
complete POST has reached the loopback TLS peer. The peer sends no reply
on the first connection and observes client closure. The one available
pool slot then serves a different query on a fresh TLS connection, without
replaying the abandoned query. This does not claim that HTTP/2 or HTTP/3
preserves the same connection after a stream is abandoned.

When concurrent EDNS queries share an uncacheable upstream answer, the
follower preserves the extended response code but receives its own OPT.
The no-default-features test checks distinct transaction IDs, one upstream call,
no shared COOKIE options, and no cache insertion.

The application-supplied DoH transport boundary checks the original query
deadline for both successful and failed exchanges. A late I/O error is a
timeout; a timely TLS error keeps its category. The native runtime fixture
deliberately delivers a late error without an outer timer. Without an injected
executor the application transport still must bound or cancel its own I/O.

The UDP-to-TCP fallback fixtures bind UDP to an OS-selected loopback port
first, then bind TCP to that exact address. Windows CI can reject consecutive
TCP-selected ports when explicitly reused for UDP. The fixture still requires
one shared endpoint; it retries a bounded number of unavailable TCP ports
without changing socket sharing, privileges or DNS behavior.

The no-default-features pool suite runs connect ownership on Async Lattice:
cancelling the first waiter releases its permit but not the pool's connect;
a second waiter receives and reuses that same connection. This fixture uses
a controlled connector, not a TCP socket. The explicit runtime contract also
uses an injected logical clock on the native scheduler: an already expired
request starts no task, and the janitor closes the idle connection at its
logical deadline without an explicit sweep. The same test checks the
single idle-close observation outside the pool lock, no early event at
19 seconds, and a fresh connection after closure. Other legacy virtual-time
idle/lifetime cases remain separate.
The pool observer regression also runs without the Tokio runtime: emitted
callbacks can panic without losing the only admission permit or preventing
connection reuse and replacement. It checks that callbacks run outside the
pool lock.


The native framed listeners give each complete read, resolution and write
a separate caller-configured deadline. A DoT loopback fixture first fills
the only connection slot with a fully received query whose backend does not
respond. Its resolution expires and releases the slot; a second client
authenticates and receives an answer without restarting the listener.
The native DoH/1.1 and DoH/2 counterparts fill the only slot with a complete
POST whose resolver stays pending. The server deadline drops that resolution
exactly once and admits a second TLS client, which receives a valid GET
answer. The first client cannot time out before the listener in these tests.
The native TCP listener test
`native_tcp_listener_releases_admission_when_a_served_peer_disconnects`
keeps a served connection in its only slot, queues a request on a second
loopback connection, then closes the first peer. The second client receives
its own response without advancing the listener clock or restarting it.

`TransportTcpBackend` supports both a pipelined pool and one-shot TCP without
background tasks. The native UDP backend uses the same implementation for
truncation fallback, including with pooling disabled. The loopback tests
verify a fresh connection per one-shot request, the original wire ID and
closed sockets after success or validation failure.

The native TCP demultiplexing fixture pipelines eight requests with the same
caller ID on one loopback connection. The peer checks that their wire IDs
are distinct and replies in reverse order; each caller gets its own question
and original ID. The wrong-question, reflected-query and wrong-opcode fixtures fail only
the affected caller, then complete a follow-up query on the same connection
without retrying. The shared upstream validation checks that the response
opcode copies the request opcode ([RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.1)).
Native UDP ignores a reply with the wrong opcode and waits for the correct
one; a scripted shared DoQ exchange rejects a complete zero-ID response with
the wrong opcode and applies the existing protocol-error close policy.

The native TCP cancellation fixture waits for the real loopback peer to read
the cancelled query before dropping the caller. The peer sends its late reply
after it receives the next request, on the same connection. It checks wire ID
separation, response matching, reuse, and release of the caller's admission
slot. It covers both retained and evicted cancellation markers: only the
evicted one contributes to the unsolicited-response count.

The native TCP peer-close tests first complete a request on a real pooled
connection, then close it only after reading the next request. QUERY is
retried exactly once on a new connection and that connection is reused.
NOTIFY reports the transport failure without replay. These exercise the
same rules as the legacy scripted stream tests
`a_retry_reports_the_peer_close_the_retry_and_the_new_connection` and
`a_query_that_is_not_opcode_query_reports_no_retry`, through native sockets.

The native TCP idle test waits for EOF at the real loopback peer *before*
the caller starts another query. It checks the idle close reason and
reconnects for a subsequent request with no retry. This covers the autonomous
close and reopen behavior of the legacy scripted idle test
`an_idle_connection_is_closed_at_the_idle_timeout`. A separate native TCP
fixture holds a request beyond an idle interval, admits a second on the same
socket, and reuses it again before the idle deadline. The old deadline does
not close the refreshed connection; EOF arrives after a fresh interval
without a further acquire. This covers the busy-to-idle behavior of
`without_a_lifetime_a_connection_that_turns_idle_after_a_busy_wakeup_is_closed`.
The native variants with and without a maximum lifetime replace the legacy
Tokio activity-reset tests, without assuming that maintenance wakes while
every connection is busy.
The native TCP lifetime fixture maps
`an_old_connection_drains_and_a_new_one_takes_over` to two real sockets:
the new query uses a replacement while the old query still gets its answer;
the old socket closes once its last lease ends, without replay or idle expiry.
A separate no-default-features pool fixture advances the logical clock
from 59 to exactly 60 seconds: new leases switch from the old connection
to its replacement at the boundary, and only completion of the old
lease produces the lifetime-close event. This uses a controlled connector.
The native TCP test
`native_tcp_closes_an_unanswered_request_after_the_capped_drain_grace`
covers `a_draining_connection_is_hard_closed_after_the_grace_period` and
`the_drain_grace_is_capped_by_the_lifetime` over loopback. A non-replayable
request remains in flight after rotation. The peer holds both halves open
and observes pool-initiated EOF before an I/O deadline or a new acquisition.
The sole released admission slot is used by a follow-up on a fresh socket.
The native TCP test
`native_tcp_closes_an_unused_scale_up_socket_while_another_is_busy`
covers the earlier-idle-deadline behavior of
`a_new_idle_connection_is_closed_on_time_while_the_janitor_sleeps_on_a_long_lifetime`.
Two unanswered requests stay on the original connection; the proactively
opened spare never receives a lease and still closes at the idle deadline.
There is no new query or lease release to wake maintenance after it opens.
The native TCP test
`native_tcp_retires_only_after_three_consecutive_timeouts_without_replay`
replaces `a_timeout_is_not_retried_and_keeps_the_connection` and
`three_timeouts_in_a_row_mark_the_connection_dead`. It uses real sockets
and an injected clock: each unanswered query ends at its original read
deadline, a successful answer resets the timeout streak, and only the
third consecutive timeout closes the working connection. The next query
uses a new connection without replaying any timed-out request.
The native test
`native_tcp_connect_deadline_drops_the_attempt_and_releases_admission`
replaces `a_connect_that_never_completes_times_out_at_the_deadline`.
A controlled first attempt stalls on the native scheduler until the injected
connect deadline. The test verifies cancellation by observing the attempt's
drop, then checks that the only admission slot can complete a fresh DNS
query over TCP loopback without replaying the timed-out query.
The native TCP test
`native_tcp_retries_on_a_fresh_socket_even_with_another_warm_socket`
replaces `a_retry_never_lands_on_another_stale_connection`. It warms two
separate sockets over loopback, closes the selected peer after it reads a
query, and verifies that the one allowed retry reaches a third socket
rather than the other still-open one. The caller gets its original message
ID and the pool releases the final in-flight slot.
The native test
`native_tcp_ignores_an_unknown_response_id_until_the_original_query_times_out`
replaces `an_answer_with_an_unknown_id_is_dropped_and_the_query_times_out`.
Over one loopback TCP connection a later valid response fences processing
of the preceding unsolicited frame. The unanswered query stays pending
until its original deadline; a subsequent query succeeds on the same
socket without a retry.
The native test
`native_tcp_reads_the_full_maximum_dns_frame_and_the_following_response`
replaces `the_largest_answer_a_frame_can_carry_is_read_whole`. It receives
an exact 65,535-byte DNS message over loopback, checking all 2,400 address
records and the bytes used to reach the length boundary. The last part of
the large frame and a second response are written together, and each
caller receives its complete response on the same connection.
Other legacy virtual-time tests remain for their exact clock and pool assertions.

Resolver tests for routing observations, Fake IP, cache identity, TTL and
negative answers, cache invalidation and DNSSEC flag isolation run on
Async Lattice. Background refresh scenarios using Tokio's paused timer
remain separate; this does not change cache or resolver behavior.

Remove Tokio/async-io, Hyper and Quinn from the resulting production DNS
profiles once their behavior has a passing native replacement, not before.
Check resolved normal, build and test dependencies for the native profiles.
Keep third-party dependencies only where needed; crypto providers may use
audited implementations rather than duplicating cryptography. Reference
benchmarks can still build upstream Hickory in a separate unpublished workspace.

To check the resolved production graph (including build dependencies), run
the following for each provider (`ring`, `aws-lc`) and target
(`x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`,
`aarch64-apple-darwin`):

```sh
cargo tree -p dns-lattice --target "$target" --no-default-features \
  --features "native-transport,lattice-http2,lattice-tls-$provider" \
  --edges normal,build --prefix none --format '{p}'
```

These six graphs have no Tokio, async-io, Hyper, Quinn or h3 packages.
This does not cover test dependencies or opt-in legacy profiles: test
fixtures still depend on Tokio, `dot` still selects Tokio and Tokio Rustls,
`doh` still selects Tokio/Hyper/Quinn/h3, and `doq` still selects Tokio/Quinn.
Graph inspection is not evidence that a protocol runs natively on that target.

Run `bash scripts/verify_lattice_doq.sh` to check `lattice-doq` alone
with default features disabled. The check rejects compatibility stacks in
normal and build dependencies, confirms that both stream-I/O regression
tests are discovered, and runs the scripted DoQ suite. Pass
`--graph-only <target>` to inspect another platform without running tests.
This does not validate interoperability over a production QUIC endpoint.

Run the same script with `--native ring` or `--native aws-lc` to
check DoQ together with native transport, DoH/2, and the DNSSEC validation
feature. Each profile checks the normal/build graph and runs all DNS facade
targets. In the AWS-LC profile, Ring remains a DNSSEC signature dependency;
that does not select Ring as the TLS provider. The DoQ provider in these
tests is still scripted, and the DNSSEC feature is not full resolver validation.

The scripted finalization tests also cover the exact deadline boundary.
If sending the query completes at the deadline, the client stops only its
response half without reading it. If sending the answer completes at the
deadline, the server reports a timeout, but cannot retract the locally
accepted reply. Neither case closes the shared connection.
An incomplete request or response that ends at the deadline uses the
stream cancellation code rather than a connection-wide protocol error.
The next request can use a separate stream of the same connection.
An incomplete message received within budget remains a protocol error.

To verify the DoH/3 client adapter in the same graph as native UDP/TCP,
DoT, DoH/2, DoQ and the optional DNSSEC validator, run the two TLS
providers separately:

```sh
bash scripts/verify_lattice_doq.sh --native ring --http3
bash scripts/verify_lattice_doq.sh --native aws-lc --http3
```

This checks the production dependency graph and requires the DoQ and DoH/3
adapter regressions to be listed before running the integrated suite. The
QUIC exchanges still use injected providers; the checks do not establish
native DoH/3 interoperability or full recursive DNSSEC validation.

## Hickory conformance

Use the exact upstream version for each imported test catalog, starting with
Hickory 0.26.4 for the current comparison. Map every applicable upstream test
to an equivalent Lattice assertion (including negative cases and boundary
values), with its upstream source, Lattice test name and native CI evidence.
Port the behavioral assertions and fixtures, not Hickory's private API,
and retain upstream notices when reusing code or fixture data. If a capability
belongs in Net, Tunnel or another Lattice package, link to that package's test
and add an integration check where DNS or SDK users rely on it. Do not mark an
unmapped, skipped or unrun test as passing. This matrix is an initial capability
inventory, not an exhaustive Hickory test catalog.

Initial test mapping (Hickory 0.26.4; partial matches remain open):

| Upstream test | Lattice evidence or next contract |
|---|---|
| `hickory-resolver/src/name_server_pool.rs::test_truncated_udp_then_tcp_no_infinite_retry` | `both_native_lattice_and_hickory_fall_back_to_tcp_on_udp_truncation` covers the positive case; `native_udp_then_truncated_tcp_does_not_retry_the_query` covers the failed fallback over real loopback sockets. |
| `hickory-resolver/src/name_server_pool.rs::test_truncated_tcp_only_no_infinite_retry` | `native_tcp_rejects_truncation_without_retrying_the_connection` verifies one connection and a transport error for the incomplete answer. |
| `hickory-net/src/udp/udp_client_stream.rs::test_ignore_invalid_message_truncated_id` and `test_ignore_invalid_message_truncated_header` | `native_udp_accepts_valid_answers_after_short_and_wrong_opcode_datagrams` verifies recovery on a real native socket after a one-byte ID, an 11-byte header or a complete answer with the wrong opcode. `rejects_impossible_udp_candidates_without_calling_the_dns_decoder` separately proves the fast rejection does not replace full question validation. |

DNSSEC must cover trust anchors and key discovery, validated positive and
negative results, secure/insecure/bogus classification, and cache integration.
An AD bit from an upstream server is not local validation. The existing offline
validator and direct-anchor profile do not satisfy the resolver gate. Audit
remaining Hickory features separately, including iterative and server roles;
do not infer parity for them from forwarding benchmarks.

For a performance claim, use the same validated results, settings, workloads
and applicable security checks. Record successful answers per second, latency
tails, failures and dependency profiles. Distinguish real native tests on each
OS from cross-compilation and distinguish the application-facing result from
timeouts caused by the fixture.
