"""Offline Nmap XML import, plus v0.2-compatible export helpers.

``import_nmap_xml`` converts an *existing* ``nmap -oX`` file into a ProbeQuill schema-v3 dict,
so Nmap results can be rendered, exported, and compared with ProbeQuill scans. It never runs
Nmap and sends no packets. DTDs and entities are rejected (XXE / billion-laughs protection).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from probequill import __version__
from probequill.compare import compare_files, compare_reports
from probequill.errors import ReportError, UsageError
from probequill.models import SCHEMA_VERSION
from probequill.reporting import export_ports_csv, export_xml
from probequill.scanner import compact_ports
from probequill.schema import load_report, normalize

__all__ = [
    "compare_files",
    "compare_reports",
    "export_csv",
    "export_report",
    "export_xml",
    "import_nmap_xml",
]

MAX_INPUT_BYTES = 10_000_000
MAX_HOSTS = 4096


def export_csv(data: dict[str, Any]) -> str:
    return export_ports_csv(normalize(data))


def export_report(source: Path, destination: Path, fmt: str) -> Path:
    data = load_report(source)
    if fmt not in ("xml", "csv"):
        raise UsageError("Use --format xml or csv")
    rendered = export_xml(data) if fmt == "xml" else export_ports_csv(data)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(rendered, encoding="utf-8")
    return destination


def _integer(value: str | None) -> int:
    """Non-negative integer from an attribute, or 0. Imported files are untrusted."""
    return int(value) if value and value.isascii() and value.isdigit() and len(value) < 10 else 0


def _scanned_ports(root: ET.Element, protocol: str) -> str:
    for info in root.findall("scaninfo"):
        if info.get("protocol") == protocol and info.get("services"):
            return str(info.get("services"))
    return ""


_NMAP_DOCTYPE = re.compile(rb"<!DOCTYPE\s+nmaprun\s*>", re.IGNORECASE)


def _strip_nmap_doctype(payload: bytes) -> bytes:
    """Remove the bare ``<!DOCTYPE nmaprun>`` that every real Nmap file contains.

    Only that exact declaration (no internal subset, no SYSTEM/PUBLIC identifier) is removed;
    anything else that declares a DTD or entities is still rejected by the caller.
    """
    return _NMAP_DOCTYPE.sub(b"", payload, count=1)


def import_nmap_xml(source: Path) -> dict[str, Any]:
    """Parse an existing Nmap -oX file into a ProbeQuill v3 report dict."""
    if source.stat().st_size > MAX_INPUT_BYTES:
        raise ReportError("Nmap XML exceeds 10 MB input limit")
    payload = _strip_nmap_doctype(source.read_bytes())
    if b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
        raise ReportError("XML DTD/entities are not accepted")
    try:
        # DTDs/entities were rejected above; ElementTree never fetches external resources.
        root = ET.fromstring(payload)  # noqa: S314
    except ET.ParseError as exc:
        raise ReportError(f"Invalid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ReportError("Input file is not an Nmap XML document")
    tcp_spec = _scanned_ports(root, "tcp")
    hosts: list[dict[str, Any]] = []
    for node in root.findall("host"):
        address = next(
            (
                a.get("addr")
                for a in node.findall("address")
                if a.get("addrtype") in ("ipv4", "ipv6")
            ),
            None,
        )
        if address is None:
            continue
        hostname = node.find("hostnames/hostname")
        status = node.find("status")
        ports: list[dict[str, Any]] = []
        udp: list[dict[str, Any]] = []
        services: list[dict[str, Any]] = []
        for port in node.findall("ports/port"):
            state_node = port.find("state")
            service = port.find("service")
            number = _integer(port.get("portid"))
            if not 0 < number <= 65535:
                raise ReportError(f"Invalid port number {port.get('portid')!r} in Nmap XML")
            entry = {
                "port": number,
                "state": state_node.get("state", "unknown")
                if state_node is not None
                else "unknown",
                "reason": f"nmap: {state_node.get('reason')}" if state_node is not None else "nmap",
                "protocol": port.get("protocol", "tcp"),
            }
            if entry["protocol"] == "udp":
                udp.append(entry)
                continue
            ports.append(entry)
            if service is not None and service.get("name"):
                method = service.get("method", "")
                services.append(
                    {
                        "port": number,
                        "service": service.get("name"),
                        "product": service.get("product"),
                        "version": service.get("version"),
                        # Nmap "table" method = port-number lookup only, not a probe match.
                        "confidence": "low" if method == "table" else "high",
                        "method": f"nmap:{method or 'unknown'}",
                        "evidence": f"Nmap service detection (method={method}, "
                        f"conf={service.get('conf')})",
                        "protocol": "tcp",
                        "tls": service.get("tunnel") == "ssl",
                        "banner": None,
                        "extra": {},
                    }
                )
        extraports = sum(_integer(e.get("count")) for e in node.findall("ports/extraports"))
        hosts.append(
            {
                "target": hostname.get("name") if hostname is not None else address,
                "address": address,
                "family": "ipv6" if ":" in address else "ipv4",
                "discovery": {
                    "host": address,
                    "address": address,
                    "state": status.get("state", "unknown") if status is not None else "unknown",
                    "evidence": f"nmap: {status.get('reason') if status is not None else ''}",
                    "method": "nmap",
                    "latency_ms": None,
                },
                "ports": ports,
                "udp": udp,
                "services": services,
                "http": [],
                "tls": [],
                "tcp_ports_scanned": tcp_spec or compact_ports(int(p["port"]) for p in ports),
                "udp_ports_scanned": _scanned_ports(root, "udp"),
                "closed_ports_omitted": extraports,
                "scanned": True,
                "notes": [],
            }
        )
        if len(hosts) > MAX_HOSTS:
            raise ReportError(f"Nmap document exceeds {MAX_HOSTS} host limit")
    finished = root.find("runstats/finished")
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "ProbeQuill",
        "tool_version": __version__,
        "command": "import-nmap",
        "source": "Nmap XML",
        "nmap_args": root.get("args"),
        "nmap_version": root.get("version"),
        "started_at": root.get("startstr", ""),
        "finished_at": finished.get("timestr", "") if finished is not None else "",
        "duration_seconds": float(finished.get("elapsed", "0")) if finished is not None else 0.0,
        "status": "completed",
        "scope": [],
        "targets": [h["address"] for h in hosts],
        "config": {"source": str(source.name)},
        "hosts": hosts,
        "findings": [],
        "stats": {},
        "limitations": [
            "Imported from an existing Nmap XML file; ProbeQuill did not send "
            "any packets for this report."
        ],
        "run_id": "nmap-import",
        "synthetic": False,
        "host_count": len(hosts),
    }


def dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)
