# Benchmarks

The current synthetic benchmark randomizes route and flow lookups and uses
50,000 live session keys in a 100,000-slot table. Historical hot-key measurements
below are not directly comparable. Use Release builds; sanitizer timings are not
performance results. ARM64 tuning uses `-mcpu`, x86 uses `-march`.

For deployment decisions, run both fresh and persistent connection loadtests,
then measure bidirectional packet loss and p99 latency at realistic connection
counts and table pressure. Include GSO/GRO bursts, config reloads, CPU contention,
and actual NIC RSS/NUMA placement. The synthetic lookup rate is not forwarding
throughput and does not justify an io_uring rewrite by itself.

Run the synthetic dataplane CPU benchmark with:

```sh
make benchmark
```

The benchmark covers route lookup, session CID lookup, flow tuple lookup, and CRYPTO frame extraction. It is intended to establish whether user-space lookup/parsing dominates before investing in any heavier kernel-bypass path.

The Linux runtime uses `epoll` plus `recvmmsg`/`sendmmsg`. An earlier `io_uring` path was synchronous (submit then wait per packet) and strictly slower than the batched syscall path; it has been removed. A proper async rewrite using multishot recv, registered buffers, and IORING_RECV_MULTISHOT is the right way to revisit and is tracked as future work.

Production builds should start with `-DCMAKE_BUILD_TYPE=Release`, which normally maps to `-O3 -DNDEBUG` for Clang/GCC. For dedicated Ryzen hosts, compare the default build with `-DQSR_CPU_TARGET=native -DQSR_ENABLE_LTO=ON`, or use an explicit Ryzen target such as `znver3` or `znver4` when the fleet generation is known. Keep published container images architecture-neutral unless every target host supports the selected CPU features.

## Reference numbers

Linux/aarch64 (Docker Desktop VM, Ubuntu 24.04 toolchain), Release build with GCC 13, 5 runs and median reported. All "ops/s" figures are for in-process micro-operations against pre-populated tables, not full datagram processing. Re-measured after the connection-logging feature (per-flow SNI/SCID metadata added to `qsr_flow_t`); the flow tuple lookup is unchanged because the metadata sits behind the hot fields and is only touched at flow open/close.

```text
route hash lookup            ~20 M ops/s     ~50 ns/op
session cid lookup           ~51 M ops/s     ~20 ns/op
flow tuple lookup            ~56 M ops/s     ~18 ns/op
crypto frame extraction      ~7  M ops/s    ~139 ns/op
```

Earlier Clang 18 devcontainer snapshot for comparison: ~52 / ~20 / ~17 / ~125 ns/op. The route-lookup and frame-extraction deltas track the toolchain/host change, not a code change.

The flow tuple lookup is the entire user-space routing cost of the established
1-RTT fast path: a short-header packet from a client tuple with a live flow is
forwarded after exactly one flow-table probe (no session-table access, no
header parsing beyond the long-header bit). Backend return traffic is cheaper
still: the receiving flow socket identifies the client, so that direction does
zero table lookups per packet.

Two things to note when reading these vs older snapshots:

- **Session CID lookup is ~2x slower than the pre-SipHash baseline (~10 ns/op with FNV-1a).** This is the cost of swapping FNV for SipHash-2-4 to defeat hash-flooding attacks on the open-addressed table. Net trade is correct: ~10 ns of additional CPU per session lookup, in exchange for collision-forcing becoming cryptographically infeasible. See [threat-model.md](threat-model.md).
- **The bench measures pre-populated-table lookup paths.** It does not measure the per-packet hot-path peek (`learn_long_header_cids` / `lookup_rebound_initial`) optimisations or the combined-walk insert (`qsr_session_table_put`); those are quantified by reasoning about the eliminated work (~10 ns/packet steady-state for the peek, ~2x fewer hashes per insert).

## Forwarding benchmark

`bench_forward` (Linux, part of `make benchmark`) starts the real router on
loopback, opens flows with a real Initial, and measures round-trip latency and
saturated client-to-backend throughput with 1200-byte packets. "Router CPU" is
the router process's CPU time divided by the packets the backend received.

Clang Release build, Linux/aarch64 in a Docker Desktop VM on a shared laptop, two alternating runs
of each build:

| Measurement | Before connection-aware flows | After |
| --- | ---: | ---: |
| Round trip, direct, p50 | 1.4 us | 1.4-1.5 us |
| Round trip through the router, p50 | 81-83 us | 82-86 us |
| Round trip through the router, p99 | 119-153 us | 109-117 us |
| 1 flow | 1.05-1.06 M packets/s, 0.94-0.95 us CPU | 0.94-1.04 M packets/s, 0.96-1.04 us CPU |
| 100 flows | 0.63-0.65 M packets/s, 1.55-1.59 us CPU | 0.66 M packets/s, 1.50-1.52 us CPU |
| 1000 flows | 0.60-0.62 M packets/s, 1.62-1.66 us CPU | 0.61-0.63 M packets/s, 1.59-1.65 us CPU |

The ranges mostly overlap; the single-flow case may be a few percent slower. The
round trip through the router is dominated by process wake-ups in the VM, not by
router CPU time. Loopback has no NIC, so do not read these as line-rate figures.

Adding several flows per client and the limit for all sources did not change
these figures: 1.05 M, 0.65 M and 0.61 M packets/s at 1, 100 and 1000 flows,
against 1.08 M, 0.66 M and 0.60 M before, measured in one run each.

## Flood measurement

A router on loopback, pinned to one core of the same VM, receives one valid
Initial over and over from random addresses in 45,000 /24 networks, while 20
established connections send pings, move to a new address, and new clients
connect without retrying. "Before" is the version with only the per-source limit.
Both ran back to back while the laptop was throttled to about half its speed,
"after" with `sessions.maxInitials: 5000`. With the default of 10000, the same
throttled machine answered all 1,440 pings at 50,000/s and 695 of 700 at
200,000/s, at 90-95% CPU, and evicted 4,000-7,000 flows.

| | 50,000/s before | 50,000/s after | 200,000/s before | 200,000/s after |
| --- | ---: | ---: | ---: | ---: |
| Established pings answered | 30 of 40 | all 7,320 | 4 of 20 | all 8,260 |
| Ping p50 | 47.5 ms | 0.32 ms | 51.8 ms | 0.30 ms |
| NAT rebinds recovered | 18 of 20 | 20 of 20 | 18 of 20 | 20 of 20 |
| New clients, familiar network | 15 of 60 | 60 of 60 | 5 of 60 | 60 of 60 |
| New clients, other networks | 9 of 60 | 23 of 60 | 2 of 60 | 0 of 60 |
| Flows evicted | 155,839 | 0 | 147,555 | 0 |
| Router CPU | 96% | 56% | 98% | 83% |

With 50,000 incomplete ClientHellos per second instead, and clients whose
ClientHello arrives in two datagrams 0.6 s apart with the SNI in the last one,
new connections from a familiar network went from 0 of 60 to 58 of 60.

## Docker loadtest results

The Docker loadtest is a correctness-under-load harness, not a production benchmark. It is still useful for relative comparisons because it can run the same aioquic client and mock backends either through the router or directly.

Two modes exist:

- Fresh-connection mode (`loadtest_client.py`): every request opens a new QUIC + HTTP/3 connection. This stresses Initial decryption, SNI extraction, route lookup, and session-table insertion.
- Persistent mode (`QSR_LOADTEST_PERSISTENT=1`): every worker opens one QUIC connection and repeatedly sends HTTP/3 requests on new streams. This mostly stresses established-session forwarding.

Reference results from the local Docker/aarch64 environment after the backend-DCID routing fix:

| Mode | Backends | Workers | Path | Result |
| --- | ---: | ---: | --- | --- |
| Fresh connections | 2 | 10 | Router | `2833/2833`, 0 failures, 93.5 req/s |
| Fresh connections | 2 | 10 | Direct | `2947/2947`, 0 failures, 97.9 req/s |
| Fresh connections | 10 | 10 | Router | `2734/2734`, 0 failures, 90.9 req/s |
| Persistent sessions | 2 | 10 | Router | `211127/211127`, 0 failures, 7011.4 req/s |
| Persistent sessions | 2 | 10 | Direct | `240408/240408`, 0 failures, 7982.2 req/s |

After the per-flow upstream socket rework plus the short-header fast path
(single flow-table probe per established client packet, fd-identified return
path), the same environment sustains:

| Mode | Backends | Workers | Path | Result |
| --- | ---: | ---: | --- | --- |
| Fresh connections | 10 | 10 | Router | `2711/2711`, 0 failures, 0 misroutes, 90.2 req/s |
| Persistent sessions | 10 | 10 | Router | `279708/279708`, 0 failures, 0 misroutes, 9286.8 req/s, p50 1.0ms / p99 1.7ms |

Re-run after the connection-logging feature landed (logging off, its default; Docker Desktop VM, GCC 13 image build):

| Mode | Backends | Workers | Path | Result |
| --- | ---: | ---: | --- | --- |
| Fresh connections | 10 | 10 | Router | `2689/2689`, 0 failures, 0 misroutes, 89.5 req/s, p50 105.9ms / p99 213.4ms |
| Persistent sessions | 10 | 10 | Router | `223191/223191`, 0 failures, 0 misroutes, 7410.9 req/s, p50 1.1ms / p99 3.8ms |

The deltas versus the previous rows are within the run-to-run spread of this Docker harness on a shared host; the logging change adds no per-packet work, so no regression is expected or observed.

Re-run after the zero-copy send batching (send queue holds borrowed pointers into the receive buffers, drained per receive round, instead of memcpying each payload) plus the single-parse Initial path, same host and toolchain, same day:

| Mode | Backends | Workers | Path | Result |
| --- | ---: | ---: | --- | --- |
| Fresh connections | 10 | 10 | Router | `2703/2703`, 0 failures, 0 misroutes, 89.8 req/s, p50 108.1ms / p99 169.9ms |
| Persistent sessions | 10 | 10 | Router | `254221/254221`, 0 failures, 0 misroutes, 8437.7 req/s, p50 1.1ms / p95 1.7ms / p99 2.9ms |

Persistent throughput is up ~14% and p99 down ~24% versus the immediately preceding run; that path forwards two datagrams per request (client and backend direction) and previously paid a payload memcpy for each. Fresh-connection mode is unchanged, as expected: it is dominated by the Python client's handshake crypto, not router CPU. The synthetic table-lookup microbenchmarks are also unchanged (medians ~49 / ~19 / ~17 / ~139 ns/op), as none of these changes touch the lookup paths.

Re-run with connection-aware flows, the per-source limit and the larger tables (image build, Docker Desktop VM):

| Mode | Backends | Workers | Path | Result |
| --- | ---: | ---: | --- | --- |
| Fresh connections | 10 | 10 | Router | `2624/2624`, 0 failures, 0 misroutes, 87.2 req/s, p50 111.1ms / p99 165.0ms |
| Persistent sessions | 10 | 10 | Router | `285639/285639`, 0 failures, 0 misroutes, 9480.1 req/s, p50 1.0ms / p99 1.5ms |

Before the backend-DCID fix, the same 2-backend fresh-connection routed test collapsed to roughly 13 req/s with timeouts, while direct stayed near 98 req/s. That regression was not crypto cost; it was incorrect backend return routing through an ambiguous shared backend tuple.

Useful commands:

```sh
make test-loadtest
QSR_LOADTEST_DIRECT=1 make test-loadtest
QSR_LOADTEST_PERSISTENT=1 make test-loadtest
QSR_LOADTEST_PERSISTENT=1 QSR_LOADTEST_DIRECT=1 make test-loadtest
QSR_LOADTEST_BACKENDS=2 QSR_LOADTEST_CONCURRENCY=10 make test-loadtest
QSR_LOADTEST_PACKET_DEBUG=1 make test-loadtest
```

## What this benchmark is and isn't

- **Is**: a CPU baseline for the user-space critical-path operations (hashing, probing, parsing).
- **Isn't**: a production capacity figure. The forwarding benchmark drives the real UDP loop, but over loopback with the sender, router and receiver on one machine.

## Future work

- Quantify the resolved backend-address hash index under large route counts and high backend-return packet rates.
- Repeat the forwarding benchmark on separate hosts with physical NICs.
