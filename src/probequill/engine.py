"""Assessment orchestration: discovery -> TCP -> UDP -> services -> HTTP/TLS -> findings.

The engine is UI-agnostic. It reports progress through the small :class:`Progress` protocol so
the CLI can draw Rich progress bars while tests run silently.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol

from probequill.config import ScanOptions, options_dict
from probequill.discovery import discover_hosts
from probequill.errors import ScanCancelled
from probequill.findings import build_findings
from probequill.fingerprint import fingerprint_service
from probequill.models import (
    Assessment,
    Endpoint,
    HostResult,
    HTTPResult,
    PortResult,
    ServiceResult,
    TLSResult,
    timestamp,
)
from probequill.net import ScanContext
from probequill.scanner import (
    MAX_EXTENDED_PORTS,
    MAX_PORTS,
    compact_ports,
    parse_ports,
    scan_targets,
)
from probequill.tls import inspect_tls
from probequill.udp import scan_udp
from probequill.web import inspect_http

CLOSED_DETAIL_LIMIT = 1024


class Progress(Protocol):
    def phase(self, name: str, total: int | None) -> None: ...
    def advance(self, amount: int = 1) -> None: ...
    def log(self, message: str) -> None: ...


class NullProgress:
    def phase(self, name: str, total: int | None) -> None:
        return None

    def advance(self, amount: int = 1) -> None:
        return None

    def log(self, message: str) -> None:
        return None


BASE_LIMITATIONS = [
    "TCP connect scanning: open ports complete a full handshake and may be logged by the target.",
    "'unknown' TCP state means no conclusive answer (timeout/unreachable); it may be filtered.",
    "Findings are configuration observations backed by evidence; they are not exploitation "
    "results. ProbeQuill does not correlate versions with CVEs.",
    "Results reflect one point in time from one network vantage point.",
]


def _limitations(opts: ScanOptions) -> list[str]:
    items = list(BASE_LIMITATIONS)
    if opts.discover:
        items.append(
            "Host discovery uses ICMP echo, TCP connects and the local ARP cache: a silent "
            "host is 'unknown', never 'down'."
        )
    if opts.udp_ports:
        items.append(
            "UDP: silence is 'open|filtered'; only replies prove a port open. ICMP "
            "rate limiting can hide closed ports."
        )
    if opts.services:
        items.append(
            f"Service identification is limited to {opts.max_service_ports} open ports "
            "per host and a small set of protocols; unidentified services are reported "
            "as 'unknown' rather than guessed from the port number."
        )
    if opts.tls:
        items.append(
            "TLS trust is evaluated against this machine's CA store and clock. Legacy "
            "TLS 1.0/1.1 tests depend on the local OpenSSL build; 'untested' means the "
            "client could not offer that version."
        )
    if opts.web:
        items.append(
            "HTTP checks fetch only the requested path (default '/'), following at most "
            f"{opts.max_redirects} in-scope redirects; no crawling or fuzzing."
        )
    return items


def _record(
    host: HostResult, results: list[PortResult], scanned: list[int], opts: ScanOptions
) -> None:
    host.tcp_ports_scanned = compact_ports(scanned)
    if len(scanned) > CLOSED_DETAIL_LIMIT and not opts.show_closed:
        host.ports = [r for r in results if r.state != "closed"]
        host.closed_ports_omitted = len(results) - len(host.ports)
    else:
        host.ports = results


def run_assessment(
    command: str,
    targets: list[str],
    endpoints: list[Endpoint],
    opts: ScanOptions,
    ctx: ScanContext,
    scope: list[str],
    progress: Progress | None = None,
    run_id: str | None = None,
) -> Assessment:
    """Run the configured phases against already scope-approved, pinned endpoints.

    On cancellation, the partial assessment is returned with ``status='interrupted'``.
    """
    ui = progress or NullProgress()
    started = time.perf_counter()
    assessment = Assessment(
        command=command,
        scope=list(scope),
        targets=list(targets),
        config=options_dict(opts),
        limitations=_limitations(opts),
        stats=ctx.stats,
    )
    if run_id:
        assessment.run_id = run_id
    hosts = [HostResult.for_endpoint(ep) for ep in endpoints]
    assessment.hosts = hosts
    try:
        _run_phases(endpoints, hosts, opts, ctx, ui)
    except (ScanCancelled, KeyboardInterrupt):
        ctx.cancel.set()
        assessment.status = "interrupted"
        assessment.limitations.insert(0, "SCAN INTERRUPTED: results are partial.")
    assessment.synthetic = ctx.transport is not None
    assessment.findings = build_findings(assessment)
    assessment.finished_at = timestamp()
    assessment.duration_seconds = round(time.perf_counter() - started, 3)
    ctx.stats.duration_seconds = assessment.duration_seconds
    return assessment


def _run_phases(
    endpoints: list[Endpoint],
    hosts: list[HostResult],
    opts: ScanOptions,
    ctx: ScanContext,
    ui: Progress,
) -> None:
    by_address = {h.address: h for h in hosts}
    active = list(endpoints)

    if opts.discover:
        ui.phase("Host discovery", len(endpoints))
        discovery_ports = tuple(parse_ports(opts.discovery_ports))
        statuses = discover_hosts(
            endpoints,
            ports=discovery_ports,
            timeout=ctx.timeout,
            workers=min(opts.workers, 16),
            ctx=ctx,
            progress=ui.advance,
        )
        for endpoint, status in zip(endpoints, statuses, strict=True):
            by_address[endpoint.address].discovery = status
        if opts.only_responsive:
            active = [ep for ep, st in zip(endpoints, statuses, strict=True) if st.state == "up"]
            for host in hosts:
                if host.discovery and host.discovery.state != "up":
                    host.scanned = False
                    host.notes.append(
                        "Not port-scanned: discovery was inconclusive and "
                        "--only-responsive was set."
                    )
        ctx.check_cancelled()

    ports = parse_ports(opts.ports, max_ports=MAX_EXTENDED_PORTS if opts.full_ports else MAX_PORTS)
    if active and opts.tcp_scan:
        ui.phase("TCP scan", len(ports) * len(active))
        tcp_started = time.perf_counter()
        results = scan_targets(
            active, ports, ctx, workers=opts.workers, progress=lambda _ep, _res: ui.advance()
        )
        ctx.stats.tcp_scan_seconds = round(time.perf_counter() - tcp_started, 3)
        for endpoint in active:
            _record(by_address[endpoint.address], results[endpoint.address], ports, opts)
        ctx.check_cancelled()

    if opts.udp_ports and active:
        udp_ports = parse_ports(opts.udp_ports, max_ports=128)
        ui.phase("UDP probes", len(udp_ports) * len(active))
        for endpoint in active:
            host = by_address[endpoint.address]
            host.udp = scan_udp(
                endpoint,
                udp_ports,
                timeout=ctx.timeout,
                workers=min(4, opts.workers),
                ctx=ctx,
                all_probes=opts.udp_all_probes,
            )
            host.udp_ports_scanned = compact_ports(udp_ports)
            ui.advance(len(udp_ports))
        ctx.check_cancelled()

    if opts.services or opts.web or opts.tls:
        _identify_services(active, by_address, opts, ctx, ui)

    if opts.web or opts.tls:
        _inspect_web_tls(active, by_address, opts, ctx, ui)


def _identify_services(
    active: list[Endpoint],
    by_address: dict[str, HostResult],
    opts: ScanOptions,
    ctx: ScanContext,
    ui: Progress,
) -> None:
    jobs: list[tuple[Endpoint, int]] = []
    for endpoint in active:
        host = by_address[endpoint.address]
        open_ports = [p.port for p in host.open_ports]
        if len(open_ports) > opts.max_service_ports:
            host.notes.append(
                f"Service identification limited to the first "
                f"{opts.max_service_ports} of {len(open_ports)} open ports."
            )
        jobs.extend((endpoint, port) for port in open_ports[: opts.max_service_ports])
    if not jobs:
        return
    ui.phase("Service identification", len(jobs))

    def task(job: tuple[Endpoint, int]) -> tuple[str, ServiceResult | None]:
        endpoint, port = job
        if ctx.cancel.is_set():
            return endpoint.address, None
        try:
            result = fingerprint_service(endpoint, port, timeout=ctx.timeout, ctx=ctx)
        except ScanCancelled:
            return endpoint.address, None
        ui.advance()
        return endpoint.address, result

    with ThreadPoolExecutor(
        max_workers=min(opts.workers, 16, len(jobs)), thread_name_prefix="pq-svc"
    ) as pool:
        for address, result in pool.map(task, jobs):
            if result is not None:
                by_address[address].services.append(result)
    for host in by_address.values():
        host.services.sort(key=lambda s: s.port)
    ctx.check_cancelled()


def _inspect_web_tls(
    active: list[Endpoint],
    by_address: dict[str, HostResult],
    opts: ScanOptions,
    ctx: ScanContext,
    ui: Progress,
) -> None:
    jobs: list[tuple[str, Endpoint, ServiceResult]] = []
    for endpoint in active:
        for svc in by_address[endpoint.address].services:
            is_web = svc.service in ("http", "https")
            if opts.web and is_web:
                jobs.append(("http", endpoint, svc))
            if opts.tls and (svc.tls or svc.service == "https"):
                jobs.append(("tls", endpoint, svc))
    if not jobs:
        return
    ui.phase("HTTP/TLS inspection", len(jobs))
    timeout = max(ctx.timeout, 3.0)

    def task(job: tuple[str, Endpoint, ServiceResult]) -> tuple[str, HTTPResult | TLSResult | None]:
        kind, endpoint, svc = job
        if ctx.cancel.is_set():
            return endpoint.address, None
        try:
            result: HTTPResult | TLSResult
            if kind == "http":
                scheme = "https" if svc.service == "https" or svc.tls else "http"
                result = inspect_http(
                    endpoint,
                    scheme,
                    svc.port,
                    "/",
                    timeout,
                    ctx=ctx,
                    follow_redirects=opts.follow_redirects,
                    max_redirects=opts.max_redirects,
                )
            else:
                result = inspect_tls(
                    endpoint, svc.port, timeout, ctx=ctx, check_legacy=opts.check_legacy_tls
                )
        except ScanCancelled:
            return endpoint.address, None
        ui.advance()
        return endpoint.address, result

    with ThreadPoolExecutor(max_workers=min(8, len(jobs)), thread_name_prefix="pq-web") as pool:
        for address, item in pool.map(task, jobs):
            if isinstance(item, HTTPResult):
                by_address[address].http.append(item)
            elif isinstance(item, TLSResult):
                by_address[address].tls.append(item)
    for host in by_address.values():
        host.http.sort(key=lambda h: h.port)
        host.tls.sort(key=lambda t: t.port)
    ctx.check_cancelled()


def run_web(
    url: str,
    endpoint: Endpoint,
    scheme: str,
    port: int,
    path: str,
    opts: ScanOptions,
    ctx: ScanContext,
    scope: list[str],
    run_id: str | None = None,
) -> Assessment:
    """Inspect one URL (and its TLS endpoint for https) without a port scan."""
    started = time.perf_counter()
    assessment = Assessment(
        command="web",
        scope=list(scope),
        targets=[url],
        config=options_dict(opts),
        limitations=_limitations(opts),
        stats=ctx.stats,
    )
    if run_id:
        assessment.run_id = run_id
    host = HostResult.for_endpoint(endpoint)
    assessment.hosts = [host]
    try:
        host.http.append(
            inspect_http(
                endpoint,
                scheme,
                port,
                path,
                max(ctx.timeout, 3.0),
                ctx=ctx,
                follow_redirects=opts.follow_redirects,
                max_redirects=opts.max_redirects,
            )
        )
        if scheme == "https" and opts.tls:
            host.tls.append(
                inspect_tls(
                    endpoint,
                    port,
                    max(ctx.timeout, 3.0),
                    ctx=ctx,
                    check_legacy=opts.check_legacy_tls,
                )
            )
    except (ScanCancelled, KeyboardInterrupt):
        assessment.status = "interrupted"
    assessment.findings = build_findings(assessment)
    assessment.finished_at = timestamp()
    assessment.duration_seconds = round(time.perf_counter() - started, 3)
    ctx.stats.duration_seconds = assessment.duration_seconds
    return assessment


def run_tls(
    endpoint: Endpoint,
    port: int,
    opts: ScanOptions,
    ctx: ScanContext,
    scope: list[str],
    run_id: str | None = None,
) -> Assessment:
    started = time.perf_counter()
    assessment = Assessment(
        command="tls",
        scope=list(scope),
        targets=[f"{endpoint.host}:{port}"],
        config=options_dict(opts),
        limitations=_limitations(opts),
        stats=ctx.stats,
    )
    if run_id:
        assessment.run_id = run_id
    host = HostResult.for_endpoint(endpoint)
    assessment.hosts = [host]
    try:
        host.tls.append(
            inspect_tls(
                endpoint, port, max(ctx.timeout, 3.0), ctx=ctx, check_legacy=opts.check_legacy_tls
            )
        )
    except (ScanCancelled, KeyboardInterrupt):
        assessment.status = "interrupted"
    assessment.findings = build_findings(assessment)
    assessment.finished_at = timestamp()
    assessment.duration_seconds = round(time.perf_counter() - started, 3)
    ctx.stats.duration_seconds = assessment.duration_seconds
    return assessment
