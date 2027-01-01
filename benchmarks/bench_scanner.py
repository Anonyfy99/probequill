"""Reproducible TCP scanner benchmark: ProbeQuill v0.2 vs v1.0 on loopback.

Usage:
    python benchmarks/bench_scanner.py --old-src /path/to/probequill-v0.2/src --runs 3

Every measurement is taken in a fresh subprocess (so peak RSS is per run) against servers on
127.0.0.1 that this script starts itself. Nothing leaves the machine. Results are printed as JSON
and a Markdown table; nothing is estimated.

Scenarios:
  * ``closed-1024``   — ports 1-1024 (a few open listeners, the rest refused)
  * ``full-65535``    — all 65,535 ports
  * ``timeouts-20``   — 20 ports whose accept backlog is full, so SYNs are dropped (real timeouts)
  * ``multihost-8x1024`` — 8 loopback hosts (127.0.0.1-8) x ports 1-1024; host .2 has 20
    timing-out ports. Same total concurrency (16) for both versions: v0.2 ``map_network``
    (2 hosts x 8 workers) vs v1.0 ``scan_targets`` (one 16-worker pool).
"""

from __future__ import annotations

import argparse
import json
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

WORKER = r"""
import json, resource, socket, sys, time
mode, src, workers, timeout = sys.argv[1:5]
ports_json = sys.stdin.read()
sys.path.insert(0, src)
ports = json.loads(ports_json)
from probequill.models import Endpoint
endpoint = Endpoint("127.0.0.1", "127.0.0.1", socket.AF_INET)
start = time.perf_counter()
if mode in ("old-multi", "new-multi"):
    hosts = [Endpoint(f"127.0.0.{i}", f"127.0.0.{i}", socket.AF_INET) for i in range(1, 9)]
    if mode == "old-multi":
        from probequill.mapping import map_network
        data = map_network(hosts, ports, timeout=float(timeout), workers=8, host_workers=2)
        results = [type("R", (), p) for h in data["hosts"] for p in h["ports"]]
        for r in results:
            r.state, r.reason = r.__dict__.get("state"), r.__dict__.get("reason")
        attempts = len(ports) * len(hosts)
        timeouts = 0
    else:
        from probequill.net import ScanContext
        from probequill.scanner import scan_targets
        ctx = ScanContext(timeout=float(timeout), retries=0, rate=0)
        grouped = scan_targets(hosts, ports, ctx, workers=16)
        results = [r for rs in grouped.values() for r in rs]
        attempts = ctx.stats.tcp_attempts
        timeouts = ctx.stats.tcp_timeouts
elif mode == "old":
    from probequill.scanner import scan_ports
    results = scan_ports(endpoint, ports, float(timeout), int(workers))
    attempts = len(ports)
    timeouts = sum(1 for r in results if r.state == "unknown")
else:
    from probequill.net import ScanContext
    from probequill.scanner import scan_targets
    ctx = ScanContext(timeout=float(timeout), retries=0, rate=0)
    results = scan_targets([endpoint], ports, ctx, workers=int(workers))["127.0.0.1"]
    attempts = ctx.stats.tcp_attempts
    timeouts = ctx.stats.tcp_timeouts
elapsed = time.perf_counter() - start
states = {}
reasons = {}
for r in results:
    states[r.state] = states.get(r.state, 0) + 1
    if r.state == "unknown":
        reasons[r.reason] = reasons.get(r.reason, 0) + 1
print(json.dumps({"seconds": elapsed, "attempts": attempts, "states": states,
                  "unknown_reasons": reasons, "timeouts": timeouts,
                  "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024}))
"""


def listeners(count: int) -> list[socket.socket]:
    socks = []
    for _ in range(count):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(64)
        socks.append(s)
    return socks


def blackholes(
    count: int, address: str = "127.0.0.1", fixed: list[int] | None = None
) -> tuple[list[int], list[socket.socket]]:
    keep, ports = [], []
    for index in range(count):
        s = socket.socket()
        s.bind((address, fixed[index] if fixed else 0))
        s.listen(0)
        port = s.getsockname()[1]
        keep.append(s)
        for _ in range(8):
            f = socket.socket()
            f.setblocking(False)
            f.connect_ex((address, port))
            keep.append(f)
        ports.append(port)
    time.sleep(0.3)
    return ports, keep


def run(mode: str, src: str, ports: list[int], workers: int, timeout: float) -> dict:
    out = subprocess.run(
        [sys.executable, "-c", WORKER, mode, src, str(workers), str(timeout)],
        input=json.dumps(ports),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--old-src", required=True, help="src/ directory of ProbeQuill v0.2")
    parser.add_argument("--new-src", default=str(Path(__file__).resolve().parents[1] / "src"))
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    open_socks = listeners(5)
    open_ports = sorted(s.getsockname()[1] for s in open_socks)
    hole_ports, keep = blackholes(20)
    scenarios = [
        ("closed-1024", sorted(set(range(1, 1025)) | set(open_ports)), 8, 0.8),
        ("full-65535", list(range(1, 65536)), 32, 0.8),
        ("timeouts-20", hole_ports, 8, 0.8),
    ]
    _, keep2 = blackholes(20, "127.0.0.2", list(range(1001, 1021)))
    keep += keep2
    scenarios.append(("multihost-8x1024", list(range(1, 1025)), 16, 0.8))
    results = []
    for name, ports, workers, timeout in scenarios:
        modes = (
            (("old-multi", args.old_src), ("new-multi", args.new_src))
            if name.startswith("multihost")
            else (("old", args.old_src), ("new", args.new_src))
        )
        for mode, src in modes:
            runs = [run(mode, src, ports, workers, timeout) for _ in range(args.runs)]
            seconds = [r["seconds"] for r in runs]
            last = runs[-1]
            results.append(
                {
                    "scenario": name,
                    "version": "v0.2" if mode.startswith("old") else "v1.0",
                    "ports": len(ports),
                    "workers": workers,
                    "timeout": timeout,
                    "runs": args.runs,
                    "median_seconds": round(statistics.median(seconds), 3),
                    "min_seconds": round(min(seconds), 3),
                    "max_seconds": round(max(seconds), 3),
                    "attempts": last["attempts"],
                    "attempts_per_second": round(last["attempts"] / statistics.median(seconds), 1),
                    "states": last["states"],
                    "unknown_reasons": last["unknown_reasons"],
                    "timeouts_counted": last["timeouts"],
                    "peak_rss_mb": round(max(r["peak_rss_mb"] for r in runs), 1),
                }
            )
    for s in open_socks + keep:
        s.close()
    print(
        json.dumps(
            {"python": sys.version.split()[0], "platform": sys.platform, "results": results},
            indent=2,
        )
    )
    print(
        "\n| Scenario | Version | Ports | Workers | Median s | Attempts/s | States | "
        "Unknown reason | Peak RSS MB |"
    )
    print("|---|---|---|---|---|---|---|---|---|")
    for r in results:
        reasons = "; ".join(f"{k} ×{v}" for k, v in r["unknown_reasons"].items()) or "—"
        states = ", ".join(f"{k} {v}" for k, v in sorted(r["states"].items()))
        print(
            f"| {r['scenario']} | {r['version']} | {r['ports']} | {r['workers']} | "
            f"{r['median_seconds']} | {r['attempts_per_second']} | {states} | {reasons} | "
            f"{r['peak_rss_mb']} |"
        )


if __name__ == "__main__":
    main()
