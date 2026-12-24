# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) from 1.0 onward. Pre-1.0 releases may break wire-adjacent behaviour without a major bump.

## [Unreleased]

### Breaking changes

- Removed `cidEncoding`, the route field `serverId`, and `docs/cid-routing.md`. A configuration that still contains them is rejected. Use `quicLb` with `quicLbServerIds` instead; backends must issue QUIC-LB connection IDs.
- `sessions.maxInitialsPerSource` limits new-connection packets to 2000 per second per IPv4 /24 or IPv6 /64 by default. Clients behind one proxy, NAT or Kubernetes node address (`externalTrafficPolicy: Cluster`) share that budget. Raise it, or set `0` to disable the limit.
- The default `sessions.maxSessions` rises from 100000 to 250000, and memory use with it: about 50 MiB idle, about 240 MiB in a test with 58,000 flows.
- Outside transparent mode, flow capacity is limited to 90% of `net.ipv4.ip_local_port_range`. Widen the range to use a larger `maxSessions`.
- A flow expires after 10 seconds without client packets, instead of `idleTimeout`, until the client has used a connection ID chosen by its backend.
- `sessions.maxInitials` limits new-connection packets from all sources together to 10000 per second. Half of that is reserved for networks where a client completed a handshake in the last 24 hours, so right after an upgrade or restart new connections are limited to 5000 packets per second. Raise it on faster hardware, or set `0` to disable the limit.
- A new backend on a client tuple no longer replaces the existing flow. Up to four flows run side by side, and a packet with an unknown connection ID is copied to each of them.
- With `quicLb`, a fresh Initial is routed by SNI even if its random connection ID decodes to an assigned server ID.
- The `SIGUSR1` counter line has new keys. `draining` is now `drain_drops`.
- Helm: the metrics port (9090/TCP) is on by default, with liveness and readiness probes on `/healthz` and a matching NetworkPolicy rule. Pods set the safe sysctl `net.ipv4.ip_local_port_range`, and the memory request and limit rise to 128Mi and 512Mi. Values containing `config.cidEncoding` or a route `serverId` are rejected.

### Flow protection and capacity

- An Initial with a spoofed source address can no longer redirect the connection that uses that address, whatever connection IDs the backends use.
- QUIC connections from one client socket can use up to four backends, also after they switch connection IDs. Clients that do so right after the handshake used to lose all but one connection.
- After a NAT rebind of such a socket, each connection finds its own backend again.
- During a flood from many networks, established connections, NAT rebinding, and new connections from recently seen networks keep working. See `docs/benchmarks.md` for a measurement.
- Clients get session-table entries only after they answered their backend, so spoofed packets no longer push out the entries needed for NAT rebinding. A connection takes two or three entries instead of four to five.
- The table for ClientHellos that span several datagrams holds 8192 datagrams instead of 64 ClientHellos.
- Under table pressure, flows closest to their own expiry are evicted first, so unvalidated flows go before established ones.

### Metrics

- Added `metrics.listen` (Linux): Prometheus counters on `/metrics` and a health check on `/healthz`. Dropped packets are counted by reason, and copies of packets by `qsr_copies_total`.

### Benchmarks and fuzzing

- `make benchmark` now also measures forwarding through the real router (`bench_forward`).
- `make fuzz-smoke` runs each fuzzer for `FUZZ_SECONDS` (default 60) instead of 1,000 inputs.

### Connection logging

- `conn: open` and `conn: close` records now carry `via=<ip:port>`, the source address and port of the flow's upstream socket, which is the peer the backend sees. Backends only observe the router, so this is the value that joins a backend log line to the client tuple in `src`. Read with `getsockname(2)` per logged event; forwarding paths are unchanged.

### Transparent client source

- Added optional Linux `listen.transparent` (`false` by default): every upstream socket binds the client's address and port with `IP_TRANSPARENT`, so backends see the real client tuple and `via=` equals `src`. Startup probes the capability; a failed bind drops the flow instead of falling back to the router address. Return-path routing stays with the administrator. Changes require restart.
- Backend hosts that resolve to both IPv4 and IPv6 now serve clients of both families in transparent mode: the first address of each family is kept, and the client's family selects one ([#12](https://github.com/peinser/quic-sni-router/issues/12)). Without transparent mode the resolver's first address is still used for every client.
- Added counters for open failures, tuple conflicts and family mismatches, and a rate-limited error line per class. Per-route family warnings on reload follow the running mode, not the ignored value in the new file.
- Added the Helm value `config.listen.transparent` with boolean schema validation and ConfigMap rendering. Setting it to `true` sets the Service's `externalTrafficPolicy` to `Local` (for `LoadBalancer` and `NodePort`), overriding `service.externalTrafficPolicy`, and `helm install`/`helm upgrade` print a warning saying so. Documented the remaining Kubernetes conditions: the capability, and a return path the chart does not install.
- Corrected the Helm notes and Service template comment that called `externalTrafficPolicy: Local` the chart default; the default is `Cluster`.
- Documented, per load balancer (MetalLB L2 and BGP, Cilium BGP, Cilium L2 announcements, cloud, `ClusterIP`) and per backend placement, what to do in Kubernetes, including a Cilium L2 announcement setup that runs a router on every lease candidate and why Cilium's per-pod source check rules out backends in other pods.

### End-to-end tests

- The hot-reload test no longer fails at random after a successful reload: it piped `docker logs` into `grep -q` under `pipefail`, so `docker logs` could die of SIGPIPE after the match was found.
- Failure dumps in the Docker end-to-end tests now include the containers' stderr, where the router logs; they printed nothing before.
- `make test-e2e-transparent` also runs the router against a hostname with an IPv4 and an IPv6 address: both client families, either resolver order, reloads that reverse the order or remove a family, and non-transparent mode. CI now runs this test.
- Documented why source addresses need ingress anti-spoofing once backends see them, in the README and the threat model.
- Added unit tests, including IPv6 and v4-mapped clients through real sockets, and an optional end-to-end test in user namespaces that installs the README return-path recipes (IPv4, IPv6, same-host, nftables) and checks the negative cases.

### Policy routing

- Added optional Linux `listen.fwmark` (`0` by default) on the UDP listener and every upstream socket before bind/connect. Marking failures report an explicit error and never fall back to unmarked traffic. Changes require restart.
- Added Helm values, uint32 schema validation, ConfigMap rendering, example configuration, and routing/capability documentation.

### QUIC-LB wire interoperability

- Added opt-in `quicLb` decoding pinned to draft-ietf-quic-load-balancers-21: unencrypted, single-pass AES, and four-pass Feistel formats, including odd lengths and long server IDs. Configuration IDs 0–6 can coexist for rotation; reserved ID 7 is unroutable.
- Added per-route `quicLbServerIds` hexadecimal mappings with configuration-scoped hash indexes. Valid decoded mappings take precedence over tuple state, except for fresh Initials, and work with QUIC invariant long-header fields.
- Added draft/QUICHE vectors, packet/rebind/reload regressions, and a decoder fuzzer. Router-process steering and shared socket state remain separate work.
- Removed the custom variadic logger: callers format with `snprintf` before invoking the bounded writer, eliminating CI's C23 `va_list` analyzer failure without suppressing it.

### Security and Linux reliability

- Upstream sockets are explicitly bound and connected: unrelated return sources are filtered, port exhaustion is detected before publishing a flow, and backend-family changes create a new socket. Flow closure flushes queued descriptors before reuse.
- Snapshotted session destinations across alias insertion and removed duplicate pressure eviction.
- Reload only on completed config writes/atomic replacements; parse and DNS resolution use one background worker with bounded pending work.
- Added 64 KiB GRO slots, ancillary-truncation rejection, GSO with fallback, dual-stack listener preference, bracketed IPv6 parsing, and reply-source/interface preservation.
- Added effective socket/port diagnostics, SIGUSR1 counters, bounded asynchronous lifecycle logs, and SIGUSR2 connection draining. SIGTERM still closes active connections immediately.
- Instrumented the fuzzed library, added protected v1/v2 seeds and packet-path regressions, randomized synthetic lookups, and ordered Helm publication after successful image publication.

### Changed (packaging)

- **The arm64 image is built natively instead of under QEMU.** The image and chart publishing jobs run on GitHub-hosted runners, with the arm64 leg on `ubuntu-24.04-arm`, so arm64 is no longer cross-built under emulation.
- **Container images are published to GitHub Container Registry.** The image workflow still builds per-arch images by digest into the on-prem registry and assembles the multi-arch manifests there, then copies the finished manifests to `ghcr.io/<owner>/quic-sni-router` in the same `imagetools create` invocation. Both registries carry the same `<version>-<sha>` and `<version>-<sha>-debug` tags; pushes to `main` additionally get `latest` and `latest-debug`. GHCR is the public location and is now the default in the Helm chart (`image.repository`) and in `make docker-build` (`IMAGE_REPO`).
- **`docker/Dockerfile` and `tests/e2e/http3/Dockerfile` take a `BASE_IMAGE` build argument**, defaulting to the public `docker.io/library/ubuntu:24.04` and `docker.io/library/python:3.12-slim`. CI overrides the production image's base with the on-prem pull-through mirror. This makes both images buildable outside the Peinser network, and lets the `docker-e2e` and `loadtest` CI jobs drop their registry login so they can run on pull requests from forks.

### Fixed (performance/correctness follow-up)

- **Session aliases no longer expire under an active connection.** The 1-RTT fast path refreshes only the flow, so every session-table entry of a long-lived connection (tuple alias, learned CID aliases) used to expire after `idleTimeout` even with continuous traffic, silently breaking NAT rebinding for connections older than that. Aliases now carry an owner link to their flow (slot + generation id, `qsr_session_table_put_owned`), and the incremental expiry sweep keeps an idle-expired entry alive while its owning flow still sees traffic (`qsr_runtime_session_keepalive`); tuple-keyed entries without an owner fall back to a flow lookup. Costs nothing per packet: the check runs only for entries whose idle timeout already elapsed, at sweep rate. Generation ids prevent a recycled flow slot from keeping a stranger's alias alive.
- **Zero-copy send batching.** The send queue now stores borrowed payload pointers into the receive batch buffers instead of memcpying up to 1500 bytes per forwarded datagram, and drains at the end of every receive round (before the buffers are reused). Destinations stay by-value because a flow slot can be recycled before the queue drains. Removes the single largest per-packet CPU cost in user space after the table lookups.
- **Initial packets are parsed once, not twice.** `handle_client_packet` already parses the Initial header for the pair-alias lookup; the fresh-SNI path now reuses that result instead of re-parsing inside `route_initial_datagram`.
- **Stale `cid_len_mask` bits are retired.** The short-header CID scan consults a bitmask of learned DCID lengths; bits were only ever added, so one transient session with an unusual CID length cost an extra probe per unknown-tuple packet forever. The incremental sweep now rebuilds the mask over each full cursor cycle (insertions OR into both the live and pending masks, so no lookup can miss mid-cycle).
- Connection-log addresses no longer show IPv4 clients in the dual-stack listener's `[::ffff:a.b.c.d]` mapped form; they are unmapped to plain `a.b.c.d:port` at display time (field reports from a Debian 13 cluster). The session/flow keys are untouched.
- New `tests/e2e/rebind/` (`make test-e2e-rebind`) guards the keepalive fix end to end: a QUIC connection aged past `sessions.idleTimeout` under continuous 1-RTT traffic rebinds to a new source port and must keep working. Verified to fail against the pre-fix router and pass with the fix. Unit tests cover the keep-callback sweep semantics, the owner-link generation-id check against recycled flow slots, and stale mask-bit retirement.

### Added

- **Backend connection logging** (`logging.connections: true`, default off, hot-reloadable): one stderr line per backend flow establishment (`conn: open src=<ip:port> sni=<name> scid=<hex> backend=<ip:port>`) and one per teardown with a close reason (`idle`, `evicted`, `reload`, `shutdown`, `reroute`, `error`) and the flow duration. Implemented as a close hook on the flow table plus per-flow metadata (SNI, client Initial SCID, open timestamp) stamped once at flow creation; the per-packet forwarding paths are untouched, so the feature has no packet-rate cost whether enabled or not. Exposed in the Helm chart as `config.logging.connections`.

### Fixed

- **Hot reload silently dropped `cidEncoding` changes**: `reload_from_path` swapped routes and idle timeout but never copied the freshly parsed CID codec, so rotating (or enabling/disabling) the encoded-CID key required a process restart while the log claimed `reload: ok`. The codec now swaps atomically with the routes and the reload log announces the change. `logging.connections` is hot-swapped the same way.

- **Concurrent connections to one backend (per-flow upstream sockets)**: the single-socket dataplane could not correctly demultiplex backend return traffic for more than one concurrent QUIC connection per backend whenever the packets carried no routable bits: clients using zero-length connection IDs (Chrome does), post-handshake rotated CIDs (NEW_CONNECTION_ID is encrypted and invisible to a pass-through router), and stateless resets all fell back to a single shared `backend_ip:port -> client` reverse tuple, which only ever points at the most recent sender. Every client tuple now gets a dedicated unconnected upstream UDP socket (`qsr_flow_table`): the backend sees one router source port per client and return datagrams are routed by the receiving fd, with zero dependence on packet contents. Clients still see all traffic from the router's listen tuple. The flow table is bounded at `maxSessions / 4` with LRU eviction; `RLIMIT_NOFILE` is raised to the hard limit at startup and `EMFILE` degrades to LRU flow recycling. Hot reload hard-cutovers flows whose backend was removed, mirroring session eviction. This supersedes the DCID-first backend return routing and reverse-tuple refresh fixes below, whose mechanisms (backend-source classification, reverse tuple aliases, client-SCID aliases) are removed from the dataplane; per-connection session-table entries shrink from ~5 to ~4. The Linux event loop is now one epoll set over listen + flow + inotify fds with bounded `recvmmsg` drains; the send batcher groups consecutive same-fd datagrams into single `sendmmsg` calls; the non-Linux fallback is a nonblocking `poll()` loop. New `tests/e2e/flows/` asserts two clients to one backend get distinct upstream tuples and that interleaved CID-less return packets reach the right client (`make test-e2e-flows`, wired into CI).

- **Backend QUIC Retry routing**: Retry packets are long-header packets but not Initials, so the router previously did not learn the backend's Retry SCID. Post-Retry client Initials now route via that learned DCID alias instead of needing to decrypt and re-parse the second ClientHello flight. Long-header backend responses can also use a learned DCID-to-client alias even when the observed backend source tuple does not exactly match the configured backend address, which is useful behind Kubernetes/NAT paths.
- **Dynamic backend source classification**: backend packets may arrive from a selected pod tuple rather than the configured Service tuple. The router now treats observed backend-source tuples as known backends for stale-Initial, CID, and post-idle reset routing decisions, preventing those pod tuples from being mistaken for clients after backend idle expiry.
- **Post-idle stateless reset routing**: established client-to-backend packets now refresh the backend-to-client reverse tuple before forwarding, and backend-to-client packets pin the client tuple back to the observed backend source. This keeps backend stateless resets generated after a backend idle timeout on the client tuple that triggered them, instead of following stale reverse state from an earlier packet or a Kubernetes Service/pod tuple mismatch.
- **Partial ClientHello SNI extraction**: resumed Chromium/Brave QUIC handshakes can produce a larger ClientHello where SNI is present in the first Initial but later PSK/resumption extensions are not. The SNI parser now returns as soon as the complete server_name extension is available instead of requiring the entire declared ClientHello body.
- **Fragmented Initial routing**: fresh client Initials whose CRYPTO data arrives across multiple datagrams can now be buffered briefly and routed once enough contiguous ClientHello bytes are available to read SNI. The pending buffer is bounded by source/CID, packet count, datagram size, and idle timeout, and is heap allocated so constrained Kubernetes stacks do not crash before startup logs are emitted.
- **Source-port-reuse misrouting**: when the kernel quickly reassigned an ephemeral UDP source port to a fresh `connect()`, the new QUIC Initial arrived on a tuple that matched a stale forward-alias from the previous connection in our session table, and was misrouted to the previous backend. The wrong backend's AEAD then rejected the packet, the client retransmitted, was still misrouted, and the connection eventually timed out. `handle_packet` now routes long-header Initial packets by their (DCID, SCID) pair-key first; tuple match is only honoured for non-Initial packets, or for Initials whose tuple-matched destination is NOT a configured backend (i.e., a reverse alias for a server's Initial response). Bug discovered by the new loadtest e2e, which is the regression net going forward (zero-tolerance misroute assertion).
- **Backend reverse-tuple ambiguity**: backend return traffic was previously allowed to route through a single reverse tuple alias (`backend_ip:port -> client`). That is ambiguous because one backend UDP socket serves many concurrent QUIC connections; the alias could be overwritten by another connection, sending backend packets to the wrong client and producing AEAD rejection/timeouts. Packets from configured backends now prefer learned long-header/short-header DCID aliases before backend tuple fallback.
- **Backward-shift deletion in `table_delete_at`** had a stop-condition that fired only when `distance == 0`; the move is also invalid in the wrap-around case where the entry's natural slot is between cursor and next. Latent under FNV-1a's distribution; SipHash's better one made it observable. Replaced with the correct two-distance comparison.

### Added (testing)

- **Loadtest e2e** at `tests/e2e/loadtest/`: 10 aioquic HTTP/3 backends behind the router, a Python concurrent client (`loadtest_client.py`) that opens fresh QUIC handshakes through the router at the configured concurrency for the configured duration, verifies each response body matches the routed-to backend (catches misrouting at runtime), and reports throughput + p50/p95/p99 latency. Pass criteria: zero misrouted responses AND success rate ≥ threshold (default 95%). New `make test-loadtest` target, new `loadtest` CI job. Surfaces routing bugs that the small-scale http3 e2e (2 backends, 4 connections) can't trigger — found the source-port-reuse misrouting bug on first run.
- **Persistent loadtest mode**: `QSR_LOADTEST_PERSISTENT=1 make test-loadtest` keeps one QUIC/HTTP/3 session open per worker and sends repeated requests on new streams. `QSR_LOADTEST_DIRECT=1` bypasses the router for baseline comparison.

### Security

- Replaced FNV-1a with SipHash-2-4 in the session and route tables. A 16-byte hash key is seeded from `getrandom(2)` at process startup; an attacker controlling QUIC DCIDs or SNIs can no longer force open-addressed-table probe walks via collision crafting. RFC test vectors pinned in `tests/unit/test_hash.c`.
- Refused short single-CID aliases. `qsr_session_single_cid_key` returns an invalid key for CID lengths below `QSR_MIN_LEARNED_CID_LEN` (8, matching RFC 9000 §17.2 SHOULD); `lookup_short_header_cid` iterates from that floor. Closes a short-header false-match amplification vector where an attacker who established a connection with a 1- or 2-byte SCID could cause subsequent unrelated short-header packets to false-route at rate ≈ N_sessions / 256^len per try. Per-try probability at the new floor is ~5e-15 even at 100K sessions.
- `qsr_hash_bytes` now aborts on `getrandom` failure instead of returning a constant sentinel. The previous behaviour silently re-enabled the hash-flooding vector for the lifetime of the process; fail-hard is the correct response for a single irrecoverable condition.
- Tightened the ACK-frame `range_count` bound in `qsr_quic_extract_crypto` from `range_count > plaintext_len` to `range_count > (plaintext_len - offset) / 2`. Each range is ≥2 varint bytes, so the new bound matches the minimum encoding size and short-circuits CPU-burning loops before the varint parse.
- `qsr_config_load` rejects YAML scalars containing embedded NUL bytes. Operator config is trusted but the check is one `memchr` and removes a category of "prefix-matches-but-actually-evil" footguns from any future `strcmp` against parsed key/value strings.

### Changed

- Packet decision logging is now compiled only when `QSR_ENABLE_PACKET_DEBUG=ON`. The default image has this path compiled out; the image pipeline also publishes a matching `-debug` tag that is Release-equivalent but can emit packet traces when `QSR_DEBUG_PACKETS=1` is set.
- Restructured `src/tls_client_hello.c` around a small `reader_t` abstraction with fail-fast typed reads (`r_u8` / `r_u16` / `r_u24` / `r_skip`) and length-prefixed sub-readers that physically cannot walk past their declared parent length. Replaces 14 hand-rolled `if (offset > end || N > end - offset)` checks with one bounds check per field. Same wire-level semantics; `QSR_ERR_TRUNCATED` vs `QSR_ERR_INVALID` is now reported more accurately (a too-short handshake header was previously conflated as INVALID — it's TRUNCATED).

### Performance

- **Established 1-RTT fast path**: a short-header packet from a client tuple with a live flow is forwarded after a single flow-table probe (~17 ns); the session table is no longer consulted and no header fields beyond the long-header bit are inspected. Backend return traffic does zero table lookups per packet (the receiving flow socket identifies the client). Disabled when encoded-CID routing is enabled, which is contracted to route by decoded server_id first. New `flow tuple lookup` entry in `make benchmark`; the persistent loadtest sustains ~9.3k req/s at p50 1.0ms / p99 1.7ms in the reference Docker environment with zero misroutes.
- Session expiry now runs as a bounded incremental sweep instead of scanning the entire configured session table once per second. Large `maxSessions` values no longer create predictable full-table dataplane pauses.
- Session-table eviction under pressure now samples a bounded window instead of scanning the full table for the oldest entry, and large tables begin pressure eviction before reaching 100% load to avoid pathological linear-probing stalls.
- Short-header CID lookup now skips CID lengths that have never been learned, reducing backend return-path hash probes for the common fixed-CID-length case.
- Fragmented Initial CRYPTO merge now tracks populated byte ranges and avoids scanning the full 8 KiB ClientHello buffer for every fragment.
- `qsr_route_table_has_backend` now uses a resolved backend-address hash index instead of scanning all routes. This removes an O(routes) check from backend-source detection on the dataplane path and from hot-reload session classification.
- `learn_long_header_cids` and `lookup_rebound_initial` peek the long-header bit before invoking the QUIC Initial parser. These are called on every packet of every established session, and the overwhelming majority are short-header 1-RTT packets that the parser would fast-fail anyway — peek shaves ~10ns/packet off the steady-state hot path.
- Combined `qsr_session_table_put`'s lookup + insertion-slot probe into a single open-addressing walk. The previous shape hashed and probed twice per insert; new shape walks the table once and only re-walks after eviction (bounded at exactly 2 walks per put).
- Removed a 1500-byte stack-array zero-init from `qsr_quic_decrypt_initial`; the buffer is immediately fully overwritten by a `memcpy` of the packet, so the zero-init was pure waste on every new-session decrypt.

### Added

- QUIC v2 (RFC 9369) Initial packet support — version-aware salt, HKDF labels (`quicv2 key`/`iv`/`hp`), and Initial-type-bit table. Unit tests pin v1 derivation against RFC 9001 Appendix A.1 and v2 against RFC 9369 Appendix A. End-to-end Docker test exercises both versions × both backends per run.
- Hot reload of the route configuration via `inotify` on the config directory. ConfigMap updates (or any file edit that replaces the inode) trigger re-parse, DNS re-resolve, and an atomic route-table swap. Sessions whose backend disappeared from the new config are evicted (hard cutover); sessions whose backend was preserved keep going. Parse or resolve failures keep the previous config serving traffic.
- Per-route logging: each route is logged on startup, and reloads emit `+ route`, `~ route`, `- route` diff lines plus a summary.
- libyaml-backed config parser, replacing the hand-rolled state machine. Anchors, aliases, multi-line scalars, and comments anywhere are now accepted; unknown top-level or per-route keys are still rejected as typos.
- Helm chart at [charts/quic-sni-router/](charts/quic-sni-router/) with hardened security defaults (`runAsNonRoot`, `cap drop ALL`, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`), `PodDisruptionBudget`, `topologySpreadConstraints`, and `values.schema.json`. Published to `oci://harbor.peinser.com/library/charts/quic-sni-router` on every push to main.
- Multi-arch image (`linux/amd64` + `linux/arm64`) published per push.
- Anti-amplification: client Initial datagrams shorter than 1200 bytes from unknown sources are dropped without any HKDF/AES work (RFC 9000 §14.1).
- Strict QUIC Initial validation: long-header bit, fixed bit, version-specific type bits, DCID length ≥ 8, payload length ≥ 36.
- `SIGINT`/`SIGTERM` graceful shutdown; `SIGPIPE` ignored.
- `SO_REUSEPORT` set so multiple router processes can share UDP/443; `IPV6_V6ONLY=0` for dual-stack listeners.
- Monotonic clock for session idle expiry (immune to wall-clock jumps).
- LRU eviction when the session table is at capacity, with backward-shift deletion preserving probe-chain integrity.
- Per-source rate limiting? No — see [ROADMAP.md](ROADMAP.md).

### Changed

- Removed the synchronous `io_uring` dataplane path: it did `submit; wait_cqe` per packet and was strictly slower than batched `recvmmsg`/`sendmmsg`. A proper async rewrite is in [ROADMAP.md](ROADMAP.md).
- Modernised to C23 (`-std=gnu23`, `nullptr`, `[[nodiscard]]`, designated initialisers).
- Refactored hot-reload state out of `src/udp.c` into a dedicated `qsr::runtime` module.

### Security

- See [docs/threat-model.md](docs/threat-model.md). Recent additions: the 1200-byte minimum on unknown-source Initials; stricter parser validation; the fail-closed reload that keeps the old config running on a bad update.
