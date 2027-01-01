"""v0.2 compatibility shim. New code should use :mod:`probequill.engine`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from probequill.config import ScanOptions
from probequill.engine import run_assessment
from probequill.errors import UsageError
from probequill.models import Endpoint
from probequill.net import ScanContext
from probequill.reporting import render_html, write_formats
from probequill.scanner import compact_ports


def map_network(
    endpoints: list[Endpoint],
    ports: list[int],
    *,
    timeout: float = 0.8,
    workers: int = 8,
    host_workers: int = 2,
    discover: bool = False,
    version: bool = False,
    udp_ports: list[int] | None = None,
    allow: list[str] | None = None,
) -> dict[str, Any]:
    """Run a multi-host map and return a schema-v3 report dict."""
    if not 1 <= host_workers <= 8 or not 1 <= workers <= 64 or host_workers * workers > 64:
        raise UsageError("Total concurrent TCP scan workers must be <= 64")
    if not endpoints:
        raise UsageError("Select at least one endpoint")
    opts = ScanOptions(
        ports=compact_ports(ports),
        full_ports=len(ports) > 1024,
        udp_ports=compact_ports(udp_ports) if udp_ports else None,
        timeout=timeout,
        workers=min(64, workers * host_workers),
        retries=0,
        rate=0,
        discover=discover,
        services=version,
    )
    ctx = ScanContext(timeout=timeout, retries=0)
    return run_assessment(
        "map", [e.host for e in endpoints], endpoints, opts, ctx, allow or []
    ).to_dict()


def render_map_html(data: dict[str, Any]) -> str:
    return render_html(data)


def save_map(data: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    paths = write_formats(data, output_dir, ("json", "html"))
    return paths["json"], paths["html"]
