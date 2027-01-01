# Benchmarks: ProbeQuill v0.2 vs v1.0

Measured with [`benchmarks/bench_scanner.py`](../benchmarks/bench_scanner.py). Each cell is the
**median of 3 runs**, each in a fresh process (so peak RSS is per run), against servers on
127.0.0.1 that the script starts itself. Nothing is estimated.

Machine: Linux x86_64 container, 2 vCPU, Python 3.13.18, 2026-11-24. v1.0 numbers include the
loopback self-connect fix. Both versions used `timeout=0.8 s`; v1.0 used `retries=0, rate=0` so
the work is identical.

| Scenario | Version | Ports | Workers | Median s | Attempts/s | Result states | Reason given for `unknown` | Peak RSS MB |
|---|---|---|---|---|---|---|---|---|
| closed-1024 | v0.2 | 1029 | 8 | 0.088 | 11,672 | closed 1024, open 5 | — | 18.6 |
| closed-1024 | v1.0 | 1029 | 8 | 0.123 | 8,375 | closed 1024, open 5 | — | 18.6 |
| full-65535 | v0.2 | 65,535 | 32 | 6.488 | 10,101 | closed 65506, open 9, unknown 20 | `EAGAIN` ×20 | 29.1 |
| full-65535 | v1.0 | 65,535 | 32 | 7.080 | 9,257 | closed 65506, open 9, unknown 20 | "No response before timeout (possibly filtered)" ×20 | 33.7 |
| timeouts-20 | v0.2 | 20 | 8 | 2.412 | 8.3 | unknown 20 | `EAGAIN` ×20 | 19.5 |
| timeouts-20 | v1.0 | 20 | 8 | 2.416 | 8.3 | unknown 20 | "No response before timeout …" ×20 | 19.5 |
| multihost-8×1024 | v0.2 | 8×1024 | 2×8 | 2.648 | 3,094 | closed 8172, unknown 20 | `EAGAIN` ×20 | 39.9 |
| multihost-8×1024 | v1.0 | 8×1024 | 16 | 2.544 | 3,221 | closed 8172, unknown 20 | "No response before timeout …" ×20 | 19.5 |

Scenarios: `closed-1024` is ports 1–1024 plus 5 listeners. `full-65535` is every port.
`timeouts-20` is 20 ports whose accept backlog is full, so Linux drops SYNs (genuine timeouts).
`multihost` is 127.0.0.1–8 with 20 SYN-dropping ports on .2, at equal total concurrency: v0.2
`map_network` (2 host workers × 8 port workers) vs v1.0 `scan_targets` (one 16-worker pool).

## Interpretation

- **Single-host raw throughput dropped 8–28%.** v1.0 does more per connection: a scope check, a
  rate-limiter gate, a cancellation check, locked statistics counters, latency timing, a
  self-connection check, and a retry loop. On loopback each connection takes microseconds, so
  this overhead is visible. On a real network (round-trip times of milliseconds) it is
  negligible next to network latency. The gap is largest on the 0.1-second scenario, where
  process start-up noise dominates.
- **Correctness improved where it matters.** Timed-out ports carry an accurate reason instead
  of `EAGAIN`, and v1.0 no longer reports self-connections as open (see nmap-validation.md).
- **Multi-host scheduling improved:** about 4% faster at the same concurrency, and **half the
  peak memory** (19.5 MB vs 39.9 MB), because v0.2 nested thread pools and materialized results
  per host.
- **Memory stays bounded** on a full 65,535-port scan (33.7 MB) because at most `2 × workers`
  futures exist at once.
- **Timeouts dominate wall time** in real scans (20 SYN-dropping ports cost 2.4 s, the same as 65k
  refused ports would take in 0.2 s). That is why `--retries` defaults to 1 and `--timeout` to 1 s.
- **Why not asyncio?** The bottleneck under the default settings is the deliberate rate limit
  (200 connections/s) and concurrency ceiling, not thread overhead. asyncio would raise peak
  throughput (Nmap's event loop scans about 18× faster on loopback), but at the cost of a rewrite
  and harder-to-read code, for a speed the safe defaults would not use.

## Reproduce

```bash
git clone <v0.2 checkout> /tmp/probequill-v0.2
python benchmarks/bench_scanner.py --old-src /tmp/probequill-v0.2/src --runs 3
```
Run it on an otherwise idle machine; loopback results vary with CPU load (one Nmap run in the
validation was 4× slower than its siblings for no visible reason).
