"""Load ProbeQuill reports of any schema version and normalize them to schema v3 dicts.

* v1 (ProbeQuill 0.1/0.2 ``scan/web/tls/assess``): one host at the top level.
* v2 (ProbeQuill 0.2 ``map/discover/udp/fingerprint``): ``hosts`` list, ``fingerprints``.
* v3 (ProbeQuill 1.0): native.

Reports are untrusted input (they may have been edited or come from elsewhere), so sizes are
capped and types are checked before use. Rendering code escapes every value.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from probequill.errors import ReportError
from probequill.models import SCHEMA_VERSION

MAX_REPORT_BYTES = 50_000_000


def load_report(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ReportError(f"Report not found: {path}")
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ReportError("Report exceeds the 50 MB input limit")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ReportError(f"{path} is not valid JSON: {exc}") from exc
    return normalize(data)


def normalize(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ReportError("Not a ProbeQuill JSON report (root is not an object)")
    version = data.get("schema_version")
    if version == SCHEMA_VERSION:
        if not isinstance(data.get("hosts"), list):
            raise ReportError("Invalid v3 report: 'hosts' must be a list")
        return data
    if version == 1:
        return _from_v1(data)
    if version == 2:
        return _from_v2(data)
    raise ReportError(
        f"Unsupported or missing report schema_version: {version!r}",
        hint="ProbeQuill reads schema versions 1, 2 and 3.",
    )


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _legacy_service(item: dict[str, Any]) -> dict[str, Any]:
    confidence = {"observed": "high", "inferred": "low", "unknown": "low"}.get(
        str(item.get("confidence")), str(item.get("confidence", "low"))
    )
    service = item.get("service") or item.get("name") or "unknown"
    if confidence == "low" and item.get("confidence") == "inferred":
        # v0.2 guessed from port numbers; do not carry the guess forward as evidence.
        service = "unknown"
    return {
        "port": item.get("port"),
        "service": service,
        "product": item.get("product"),
        "version": item.get("version"),
        "confidence": confidence,
        "method": item.get("method", "legacy"),
        "evidence": item.get("evidence", ""),
        "protocol": "tcp",
        "tls": False,
        "banner": None,
        "extra": {},
    }


def _base(data: dict[str, Any], command: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "ProbeQuill",
        "tool_version": str(data.get("tool", "legacy")),
        "command": command,
        "started_at": data.get("started_at", ""),
        "finished_at": data.get("finished_at", ""),
        "duration_seconds": 0.0,
        "status": "completed",
        "scope": _list(data.get("scope")),
        "targets": [],
        "config": {},
        "hosts": [],
        "findings": [],
        "stats": {},
        "limitations": _list(data.get("limitations")),
        "run_id": "legacy",
        "synthetic": False,
        "upgraded_from_schema": data.get("schema_version"),
    }


def _host(target: str, address: str, ports: list[Any]) -> dict[str, Any]:
    return {
        "target": target,
        "address": address,
        "family": "ipv6" if ":" in address else "ipv4",
        "discovery": None,
        "ports": ports,
        "udp": [],
        "services": [],
        "http": [],
        "tls": [],
        "tcp_ports_scanned": ",".join(str(p.get("port")) for p in ports if isinstance(p, dict)),
        "udp_ports_scanned": "",
        "closed_ports_omitted": 0,
        "scanned": True,
        "notes": [],
    }


def _from_v1(data: dict[str, Any]) -> dict[str, Any]:
    out = _base(data, "legacy-assess")
    target = str(data.get("target", "unknown"))
    address = str(data.get("resolved_address", target))
    host = _host(target, address, [p for p in _list(data.get("ports")) if isinstance(p, dict)])
    host["services"] = [
        _legacy_service(s) for s in _list(data.get("services")) if isinstance(s, dict)
    ]
    host["http"] = [h for h in _list(data.get("http")) if isinstance(h, dict)]
    host["tls"] = [t for t in _list(data.get("tls")) if isinstance(t, dict)]
    out["hosts"] = [host]
    out["targets"] = [target]
    out["findings"] = [
        _legacy_finding(f, target) for f in _list(data.get("findings")) if isinstance(f, dict)
    ]
    return out


def _legacy_finding(item: dict[str, Any], target: str) -> dict[str, Any]:
    return {
        "finding_id": f"LEGACY-{item.get('finding_id', '?')}-{item.get('title', '')}"[:120],
        "rule_id": "LEGACY",
        "title": item.get("title", ""),
        "category": "potential",
        "severity": item.get("severity", "informational"),
        "confidence": item.get("confidence", "low"),
        "asset": item.get("asset", target),
        "port": None,
        "protocol": None,
        "service": item.get("source"),
        "description": item.get("description", ""),
        "evidence": item.get("evidence", ""),
        "impact": item.get("impact", ""),
        "remediation": item.get("remediation", ""),
        "references": [],
        "detected_at": item.get("recorded_at", ""),
        "source": "legacy",
    }


def _from_v2(data: dict[str, Any]) -> dict[str, Any]:
    out = _base(data, "legacy-map")
    for raw in _list(data.get("hosts")):
        if not isinstance(raw, dict):
            continue
        target = str(raw.get("target", raw.get("host", "unknown")))
        address = str(raw.get("resolved_address", raw.get("address", target)))
        host = _host(target, address, [p for p in _list(raw.get("ports")) if isinstance(p, dict)])
        host["udp"] = [u for u in _list(raw.get("udp")) if isinstance(u, dict)]
        host["services"] = [
            _legacy_service(s) for s in _list(raw.get("fingerprints")) if isinstance(s, dict)
        ]
        if isinstance(raw.get("discovery"), dict):
            host["discovery"] = raw["discovery"]
        out["hosts"].append(host)
        out["targets"].append(target)
    return out
