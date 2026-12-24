# Threat Model

The router sits at the WAN edge for UDP/443 and routes by Initial-packet SNI without terminating TLS. Trust boundaries:

```text
WAN  --(UDP/443)-->  quic-sni-router  --(UDP/private)-->  backend pods
```

## Assets

- Availability of UDP 443 routing.
- Confidentiality of pod-terminated mTLS sessions (the router never sees plaintext after the ClientHello).
- Integrity of route configuration.

## Non-goals

- TLS termination.
- Private-key handling.
- Decrypting application data.
- Full QUIC stack: no version negotiation, no retry-token issuance, no path validation, no NEW_CONNECTION_ID handling.

## Primary risks

| Risk | Vector | Mitigation in this codebase |
| --- | --- | --- |
| Parser memory-safety bugs | Malformed QUIC/TLS inputs | Bounded reads, fuzz harnesses (`fuzz_quic_initial`, `fuzz_quic_frames`, `fuzz_tls_client_hello`), ASAN/UBSAN in CI, hardened parsers |
| CPU exhaustion via parse floods | High-rate forged Initial datagrams | Reject datagrams shorter than 1200 bytes from unknown sources before any HKDF/AES work (RFC 9000 §14.1 floor); reject malformed long headers before crypto |
| Reflection / amplification | Spoofed source on Initial | 1200-byte minimum enforces the protocol floor, not a no-amplification guarantee. Backends enforce their QUIC anti-amplification allowance; deploy upstream BCP 38 filtering. |
| CPU exhaustion from many networks | Initials from spoofed or real addresses in more networks than a per-source limit can cover | `sessions.maxInitials` limits decryptions and new flows for all sources together. Half is reserved for networks where a client completed a handshake in the last 24 hours. New clients elsewhere still compete with the flood; see Known gaps |
| Session- and flow-table flooding | Spam Initials to exhaust the tables | Session entries are only created once a client uses a CID chosen by its backend, which a spoofed source never sees. Flows without that proof expire after 10 s and are evicted before active ones |
| Tuple takeover with a spoofed Initial | Attacker sends an Initial for another route from a victim's address and port, to redirect the victim's connection | The new backend gets its own flow next to the existing ones. Packets go to the backend that chose their CID, or to all of the client's backends if the router does not know the CID, so an existing backend never loses traffic. Holds for zero-length and predictable CIDs too. Remaining effect: up to three extra copies of such packets, sent to configured backends |
| Pending ClientHello flooding | Incomplete ClientHellos fill the reassembly table | The table holds 8192 datagrams (about 25 MB) in sets chosen by a secret hash, so an attacker cannot aim at one client. At the default `sessions.maxInitials` a datagram survives more than a second on average, and the parts of a ClientHello normally arrive within milliseconds. A ClientHello in one datagram never uses the table |
| Metrics endpoint exposure | `/metrics` and `/healthz` are plain HTTP without authentication | Off unless `metrics.listen` is set; the chart enables it on the pod only and does not add it to the Service. Bind to a private address or restrict access |
| Stale sessions | Backend IP change without restart | Backends are resolved at startup AND on every hot reload of `config.yaml` (inotify-driven). For an IP change behind a stable hostname with no config edit, bump the ConfigMap so the file content differs, or `kubectl rollout restart` |
| Session-table hash flooding | Attacker-controlled CIDs collide on the open-addressed table, forcing O(N) probe walks per lookup | Session and route tables use SipHash-2-4 with a 16-byte per-process key seeded from `getrandom`. Collision-forcing is cryptographically infeasible. `qsr_hash_bytes` aborts on `getrandom` failure (would otherwise silently re-enable hash flooding) |
| Short-header CID false-match | Attacker plants a 1- or 2-byte CID via Initial; subsequent short-header packets from anywhere false-match it at rate ≈ N_sessions / 256^len | Single-CID aliases shorter than `QSR_MIN_LEARNED_CID_LEN` (8, matching RFC 9000 §17.2 SHOULD) are refused at table-insertion time; lookup iteration is bounded to the same floor. At len=8 with 100K sessions the per-try probability is ~5e-15 |
| Source-port-reuse misrouting | Kernel reuses an ephemeral UDP source port quickly after a previous connection closes. A fresh QUIC Initial arrives on a tuple that matches a stale forward-alias from the closed connection, and is misrouted to the previous backend. Caught by the loadtest in `tests/e2e/loadtest/`. | An Initial is never routed by its tuple, only by a known DCID or by SNI. Regression net: `tests/e2e/loadtest/` asserts zero misroutes |
| Backend return-path ambiguity | One backend UDP socket serves many QUIC connections, and backend-to-client packets may carry no routable bits at all (zero-length client CIDs, post-handshake rotated CIDs, stateless resets). Any shared return channel can deliver one client's packets to another. | Every client tuple gets a dedicated upstream socket; backend return traffic is demultiplexed by receiving fd, with no dependence on packet contents. `tests/e2e/flows/` asserts the isolation; persistent and fresh-connection loadtests compare router vs direct backend behaviour. |
| Flow-socket exhaustion | One upstream socket per concurrent client flow; a flood of new client tuples can hit `RLIMIT_NOFILE`. | Flow table is bounded (`maxSessions / 4`) with LRU eviction; on `EMFILE`/`ENFILE` the oldest flow is recycled and the open retried. `RLIMIT_NOFILE` is raised to the hard limit at startup with a warning when it cannot cover the flow table. Capacity also stays below the ephemeral port range outside transparent mode. |
| Reload-time disruption | Operator pushes a broken config | Reload is fail-closed: parse + DNS-resolve must both succeed before the new routes are swapped in. On any failure the previous config keeps serving and the failure is logged |
| Backend-spoofing return traffic | Attacker targets a live upstream ephemeral port | Explicitly bound, connected UDP sockets filter unrelated source endpoints in the kernel. Source spoofing still requires upstream controls and QUIC authentication. Return traffic must use the configured backend endpoint (including normal reverse NAT). |
| Spoofed sources reach backends (`listen.transparent`) | With transparent mode the backend sees the client's claimed address instead of the router's. A forged internal source passes backend allowlists that trust internal ranges. | Off by default. The router must drop internal and bogon sources at ingress (BCP 38, strict `rp_filter`, nftables `fib`). The QUIC handshake still cannot complete without the address owner. |
| Reflection at backend-adjacent hosts (`listen.transparent`) | The backend replies to the claimed client address. An address on the backend's own network receives those replies directly, bypassing the router. | Same ingress filtering. Backend QUIC anti-amplification caps the reply volume; backends that send Retry validate the address first. |
| QUIC-LB CID forgery | Attacker crafts a CID that decodes to an assigned server ID | QUIC-LB CIDs are routing hints, not credentials: the packet reaches that backend, whose QUIC stack rejects it. See [quic-lb.md](quic-lb.md) |
| Route confusion | Ambiguous / malformed SNI | SNI is normalized to lowercase ASCII DNS, label-validated (no leading hyphen, no empty labels), max 255 chars; unknown SNI is dropped |
| Session hijack via guessed CID | Attacker injects short-header packet with known CID | The CID only decides where that one packet goes; the backend's QUIC AEAD rejects it, and packets of the real client are not affected. Out-of-scope: forgery resistance requires QUIC retry tokens, which this router does not issue |

## Controls in code

- Hard datagram cap (`QSR_MAX_DATAGRAM_SIZE` = 1500) and ClientHello reassembly cap (`QSR_MAX_CLIENT_HELLO_SIZE` = 8192).
- Hard session cap (`maxSessions`, default 250000) with LRU eviction on overflow.
- Idle expiry on `CLOCK_MONOTONIC` (immune to wall-clock jumps), default 60 s.
- Strict QUIC Initial validation: long-header bit, fixed bit, type bits matching the announced version's Initial encoding (v1 = `0b00`, v2 = `0b01`), version in `{v1, v2}`, DCID length >= 8, payload length >= 36.
- Reject client Initial datagrams below 1200 bytes from unknown sources.
- libFuzzer harnesses for `qsr_quic_parse_initial`, `qsr_quic_extract_crypto`, and `qsr_tls_client_hello_sni`. The Initial fuzzer drives the full deprotect -> CRYPTO -> ClientHello pipeline and covers both v1 and v2.
- Unit tests pin v1 key derivation against RFC 9001 Appendix A.1 and v2 against RFC 9369 Appendix A (see [tests/unit/test_quic_crypto.c](../tests/unit/test_quic_crypto.c)). A v1-vs-v2 differ test catches accidental cross-contamination of salts or labels.
- Config parser delegated to libyaml (well-fuzzed upstream via oss-fuzz); our wrapper validates the schema strictly (unknown keys are errors, not silent defaults).
- Hot reload (`src/runtime.c`) is fail-closed: a parse or DNS-resolve failure on the new file keeps the previous config serving traffic and logs the reason. Session disruption on reload is bounded — only sessions whose backend disappeared from the new config are evicted (`qsr_session_table_evict_if` + `qsr_route_table_has_backend`).
- ASAN/UBSAN CI run on every commit.
- SIGINT/SIGTERM flush and close immediately; SIGUSR2 stops new admission and waits for flow expiry. The LB must continue delivering established traffic during draining. SIGPIPE is ignored.
- `SO_REUSEPORT` set so the operator can scale by launching multiple dataplane processes.
- Backend return traffic is demuxed by per-client upstream flow sockets (the receiving fd identifies the client), eliminating shared-backend-tuple confusion under concurrency regardless of what CIDs the packets carry.
- Transparent mode (`listen.transparent`) fails closed: startup refuses to run without the capability, and a flow whose client-tuple bind fails is dropped instead of being sent from the router's address. `SO_REUSEADDR` is set only while binding another flow for a tuple QSR already owns, so a conflict with another process still fails.

## Operational controls that are NOT in this binary

These belong in the deployment, not the router process:

- BCP 38 / uRPF on the upstream router to drop spoofed source IPs. With `listen.transparent`, also drop internal and bogon sources on the router's own public interface, because backends then see client source addresses directly.
- Volumetric filtering (eBPF / nftables / cloud LB): the built-in limits protect the router's CPU and tables, not the link or the socket buffer.
- Backend network isolation: backends should not be reachable from the WAN; the router should reach them via a private interface or cluster network.
- Bind the listener with a Kubernetes NetworkPolicy that only allows ingress from the load balancer.
- Drop kernel capabilities and use seccomp (Docker `--cap-drop=ALL --security-opt seccomp=...`, K8s `securityContext`).
- Alerting on the exported counters (`metrics.listen`, or `SIGUSR1`).

## Known gaps

- No QUIC versions beyond v1 (RFC 9000) and v2 (RFC 9369). Other versions are dropped with `UNSUPPORTED`; silent dropping does not perform version negotiation. We do not emit Version Negotiation packets.
- No ECH inner-SNI visibility: with Encrypted ClientHello, the router sees only the outer ClientHello's cover hostname and routes based on that. Routing to the real inner hostname is impossible without terminating TLS (which we don't). Operational impact: ECH-using clients work iff the cover hostname is a configured route; otherwise they drop. Detection of ECH presence (for observability counters) is in [ROADMAP.md](../ROADMAP.md), but routing semantics will not change without TLS termination.
- No NEW_CONNECTION_ID learning: post-handshake CID issuance is encrypted. Tuple routing survives CID rotation, and learned aliases can recover NAT rebinding only while the relevant state remains on the receiving worker. Cooperating backends can use [QUIC-LB CIDs](quic-lb.md) to route unobserved CIDs. This does not share worker state or guarantee seamless load-balancer migration. Keepalive can reduce idle NAT expiry but cannot prevent all network changes.
- No retry-token issuance: the router cannot validate a client address before it forwards to the backend, so it cannot tell a spoofed Initial from a new client. It cannot send a Retry on the backend's behalf either: the backend's transport parameters must then contain the Retry's connection ID and the client's original one (RFC 9000 section 7.3), or the client closes the connection. During a flood from many networks, new clients from networks without a recent handshake therefore mostly fail. Backends must enforce their own anti-amplification (QUIC stacks do this by default).
- Zero-length or predictable backend CIDs do not prove that a client received a reply. Spoofed clients of such backends can keep a flow for `idleTimeout` instead of 10 s, and take two session entries.
