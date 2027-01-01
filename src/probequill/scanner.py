"""TCP connect scanning: bounded concurrency, retries, rate limiting, cancellation.

Why a TCP *connect* scan: it needs no root privileges and works identically on macOS, Linux,
and Windows, because the operating system performs the three-way handshake for us. The trade-off
versus a raw SYN scan (Nmap ``-sS``) is that each open port completes a full handshake and may be
logged by the target. See docs/learning-guide.md#tcp-connect-scanning.

Classification is evidence-based (see :func:`probequill.net.classify_error`):

* ``open``    — the handshake completed.
* ``closed``  — the host answered with RST (connection refused).
* ``unknown`` — timeout, unreachable, or local error. A timeout is **never** reported as closed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait

from probequill.errors import ScanCancelled, UsageError
from probequill.models import Endpoint, PortResult
from probequill.net import ScanContext, default_context, probe_tcp

COMMON_PORTS = (
    21,
    22,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    587,
    993,
    995,
    1433,
    3306,
    3389,
    5432,
    5900,
    6379,
    8000,
    8080,
    8443,
    9200,
)
WEB_PORTS = (80, 443, 8000, 8080, 8443)
TOP_100_PORTS = tuple(
    sorted(
        set(COMMON_PORTS)
        | {
            7,
            9,
            13,
            17,
            19,
            20,
            23,
            26,
            37,
            49,
            69,
            79,
            81,
            88,
            106,
            110,
            111,
            113,
            119,
            123,
            135,
            139,
            143,
            144,
            161,
            179,
            199,
            389,
            427,
            444,
            465,
            513,
            514,
            515,
            543,
            544,
            548,
            554,
            631,
            636,
            646,
            873,
            990,
            1025,
            1026,
            1027,
            1028,
            1029,
            1110,
            1433,
            1720,
            1723,
            1755,
            1900,
            2000,
            2001,
            2049,
            2121,
            2717,
            3000,
            3128,
            3986,
            4899,
            5000,
            5009,
            5051,
            5060,
            5101,
            5190,
            5357,
            5631,
            5666,
            5800,
            6000,
            6001,
            6646,
            7070,
            8008,
            8009,
            8081,
            8888,
            9100,
            9999,
            10000,
            11211,
            27017,
            32768,
            49152,
            49153,
            49154,
            49155,
            49156,
            49157,
        }
    )
)
PORT_PRESETS: dict[str, tuple[int, ...]] = {
    "top": COMMON_PORTS,
    "common": COMMON_PORTS,
    "web": WEB_PORTS,
    "top100": TOP_100_PORTS,
}
MAX_PORTS = 1024
MAX_EXTENDED_PORTS = 65535
MAX_WORKERS = 64
DEFAULT_WORKERS = 16

ProgressCallback = Callable[[Endpoint, PortResult], None]


def parse_ports(spec: str, *, max_ports: int = MAX_PORTS) -> list[int]:
    """Parse ``top``, ``web``, ``top100``, ``all``, ``22,80,443`` or ``8000-8005``.

    ``all`` and any selection above ``max_ports`` (default 1024) require the caller to raise
    ``max_ports`` explicitly — the CLI only does so with ``--full-ports``.
    """
    if not 1 <= max_ports <= MAX_EXTENDED_PORTS:
        raise UsageError("Invalid port scan limit")
    spec = spec.strip().lower()
    if spec in ("all", "1-65535", "-"):
        if max_ports < MAX_EXTENDED_PORTS:
            raise UsageError(
                "Full port scans require explicit --full-ports",
                hint="Re-run with --full-ports to scan all 65,535 TCP ports.",
            )
        return list(range(1, 65536))
    if spec in PORT_PRESETS:
        return list(PORT_PRESETS[spec])
    result: set[int] = set()
    for raw_token in spec.split(","):
        token = raw_token.strip()
        if token in PORT_PRESETS:
            result.update(PORT_PRESETS[token])
            continue
        if re.fullmatch(r"\d{1,5}", token):
            start = end = int(token)
        elif re.fullmatch(r"\d{1,5}-\d{1,5}", token):
            start, end = map(int, token.split("-"))
        else:
            raise UsageError(
                f"Invalid port token: {token!r}",
                hint="Use e.g. 22,80,443 or 8000-8100 or a preset (top, web, top100).",
            )
        if not 1 <= start <= end <= 65535:
            raise UsageError("Ports must be between 1 and 65535 and ranges must ascend")
        if end - start + 1 > max_ports:
            raise UsageError(
                f"At most {max_ports} ports may be scanned at once",
                hint="Use --full-ports to opt in to larger selections.",
            )
        result.update(range(start, end + 1))
        if len(result) > max_ports:
            raise UsageError(
                f"At most {max_ports} distinct ports may be scanned",
                hint="Use --full-ports to opt in to larger selections.",
            )
    if not result:
        raise UsageError("No ports selected")
    return sorted(result)


def compact_ports(ports: Iterable[int]) -> str:
    """Render ports as a compact range spec: [1,2,3,80] -> '1-3,80'."""
    ordered = sorted(set(ports))
    parts: list[str] = []
    index = 0
    while index < len(ordered):
        start = end = ordered[index]
        while index + 1 < len(ordered) and ordered[index + 1] == end + 1:
            index += 1
            end = ordered[index]
        parts.append(str(start) if start == end else f"{start}-{end}")
        index += 1
    return ",".join(parts)


def expand_compact(spec: str) -> set[int]:
    """Inverse of :func:`compact_ports` (accepts any ranges, no size cap)."""
    ports: set[int] = set()
    for token in filter(None, (t.strip() for t in spec.split(","))):
        if "-" in token:
            start, end = map(int, token.split("-", 1))
            # Specs also come from untrusted report files: never expand past the port space.
            if not 0 <= start <= end <= 65535:
                raise ValueError(f"Invalid port range {token!r}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(token))
    return ports


def scan_one(
    endpoint: Endpoint, port: int, timeout: float = 0.8, ctx: ScanContext | None = None
) -> PortResult:
    """Probe one TCP port on the pinned address."""
    context = ctx or default_context(timeout)
    outcome, attempts = probe_tcp(endpoint, port, context)
    stat = {"open": "tcp_open", "closed": "tcp_closed"}.get(outcome.state, "tcp_unknown")
    context.count(stat)
    return PortResult(port, outcome.state, outcome.reason, "tcp", outcome.latency_ms, attempts)


def _validate(workers: int, ports: list[int]) -> None:
    if not 1 <= workers <= MAX_WORKERS:
        raise UsageError(f"Worker count must be 1-{MAX_WORKERS}")
    if not ports or any(not 1 <= p <= 65535 for p in ports):
        raise UsageError(f"Select 1 to {MAX_EXTENDED_PORTS} valid TCP ports")


def scan_targets(
    endpoints: list[Endpoint],
    ports: list[int],
    ctx: ScanContext,
    *,
    workers: int = DEFAULT_WORKERS,
    progress: ProgressCallback | None = None,
) -> dict[str, list[PortResult]]:
    """Scan every (endpoint, port) pair through ONE bounded worker pool.

    * At most ``workers`` connections are in flight across all hosts.
    * At most ``2 × workers`` futures exist at a time, so 65,535 ports × N hosts never
      materializes millions of tasks in memory.
    * Hosts are interleaved (port-major order) so one slow host does not starve the others.
    * On cancellation, already-finished results are returned and ``ctx.cancel`` stays set.

    Returns ``{address: [PortResult, ...]}`` sorted by port.
    """
    unique_ports = sorted(set(ports))
    _validate(workers, unique_ports)
    if not endpoints:
        raise UsageError("No endpoints to scan")
    results: dict[str, list[PortResult]] = {ep.address: [] for ep in endpoints}

    def jobs() -> Iterator[tuple[Endpoint, int]]:
        for port in unique_ports:
            for endpoint in endpoints:
                yield endpoint, port

    def task(endpoint: Endpoint, port: int) -> tuple[Endpoint, PortResult | None]:
        if ctx.cancel.is_set():
            return endpoint, None
        try:
            return endpoint, scan_one(endpoint, port, ctx=ctx)
        except ScanCancelled:
            return endpoint, None

    queue = jobs()
    total = len(unique_ports) * len(endpoints)
    pool = ThreadPoolExecutor(max_workers=min(workers, total), thread_name_prefix="pq-tcp")
    pending: set[Future[tuple[Endpoint, PortResult | None]]] = set()
    try:
        for _ in range(min(2 * workers, total)):
            endpoint, port = next(queue)
            pending.add(pool.submit(task, endpoint, port))
        while pending:
            # A short wait timeout keeps the main thread responsive to Ctrl+C.
            finished, pending = wait(pending, timeout=0.25, return_when=FIRST_COMPLETED)
            for future in finished:
                endpoint, result = future.result()
                if result is not None:
                    results[endpoint.address].append(result)
                    if progress is not None:
                        progress(endpoint, result)
                if not ctx.cancel.is_set():
                    nxt = next(queue, None)
                    if nxt is not None:
                        pending.add(pool.submit(task, *nxt))
    except KeyboardInterrupt:
        # Keep what we have: the caller sees ctx.cancel set and marks the run interrupted.
        ctx.cancel.set()
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    for address in results:
        results[address].sort(key=lambda item: item.port)
    return results


def scan_ports(
    endpoint: Endpoint,
    ports: list[int],
    timeout: float = 0.8,
    workers: int = 8,
    ctx: ScanContext | None = None,
) -> list[PortResult]:
    """Scan one endpoint (v0.2-compatible signature)."""
    if not 0 < timeout <= 30:
        raise UsageError("Timeout must be >0 and <=30 seconds")
    context = ctx or ScanContext(timeout=timeout, retries=0)
    return scan_targets([endpoint], ports, context, workers=workers)[endpoint.address]
