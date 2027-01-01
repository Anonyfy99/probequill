"""Compare two assessments (any schema version) and report what changed.

Port changes are judged only where the *newer* scan actually re-checked the port. A port that
was open before but not included in the newer scan is reported as ``not_rechecked`` rather than
"closed" — v0.2 got this wrong.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from probequill.models import SEVERITY_RANK
from probequill.scanner import expand_compact
from probequill.schema import load_report, normalize


def _hosts(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(h.get("address")): h for h in data.get("hosts", []) if isinstance(h, dict)}


def _open_ports(host: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {
        int(p["port"]): p
        for p in host.get("ports", [])
        if isinstance(p, dict) and p.get("state") == "open" and "port" in p
    }


def _scanned(host: dict[str, Any]) -> set[int]:
    spec = host.get("tcp_ports_scanned")
    if spec:
        try:
            return expand_compact(str(spec))
        except ValueError:
            pass
    return {int(p["port"]) for p in host.get("ports", []) if isinstance(p, dict) and "port" in p}


def _state_of(host: dict[str, Any], port: int) -> str:
    for p in host.get("ports", []):
        if isinstance(p, dict) and p.get("port") == port:
            return str(p.get("state"))
    return "closed"  # scanned but omitted from the report => it was refused


_TLS_RULE = "PQ-TLS"
_HTTP_RULE = "PQ-HTTP"
_SVC_RULE = "PQ-SVC"


def _host_of(finding: dict[str, Any], hosts: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """The host a finding belongs to, by exact address (assets look like ``name (address)``)."""
    asset = str(finding.get("asset", ""))
    address = asset[asset.rfind("(") + 1 : -1] if asset.endswith(")") else asset
    if address in hosts:
        return hosts[address]
    return next((h for h in hosts.values() if h.get("target") == asset), None)


def _was_rechecked(finding: dict[str, Any], host: dict[str, Any] | None) -> bool:
    """True only if the newer run repeated the check that produced ``finding``.

    Absence of a finding is not evidence of a fix. A fix needs the port to have answered
    conclusively, and the inspection behind the rule (service, HTTP, TLS) to have run.
    """
    if host is None:
        return False
    port = finding.get("port")
    if not isinstance(port, int):
        return True
    states = {p.get("port"): p.get("state") for p in host.get("ports", []) if isinstance(p, dict)}
    scanned = port in _scanned(host)
    state = states.get(port, "closed" if scanned else None)
    if scanned and state == "closed":
        return True  # nothing listens any more, so the weakness is gone
    if scanned and state != "open":
        return False  # a timeout proves nothing

    def observed(kind: str, field: str | None = None) -> bool:
        return any(
            isinstance(r, dict) and r.get("port") == port and (field is None or r.get(field))
            for r in host.get(kind, [])
        )

    rule = str(finding.get("rule_id", ""))
    if rule.startswith(_TLS_RULE):
        return observed("tls", "subject")
    if rule.startswith(_HTTP_RULE):
        return observed("http", "status")
    if rule.startswith(_SVC_RULE):
        return any(
            isinstance(s, dict) and s.get("port") == port and s.get("service") != "unknown"
            for s in host.get("services", [])
        )
    return scanned


def _svc(host: dict[str, Any]) -> dict[int, tuple[Any, Any, Any]]:
    return {
        int(s["port"]): (s.get("service"), s.get("product"), s.get("version"))
        for s in host.get("services", [])
        if isinstance(s, dict) and "port" in s
    }


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    old, new = normalize(before), normalize(after)
    old_hosts, new_hosts = _hosts(old), _hosts(new)
    result: dict[str, Any] = {
        "before": {"run_id": old.get("run_id"), "started_at": old.get("started_at")},
        "after": {"run_id": new.get("run_id"), "started_at": new.get("started_at")},
        "hosts": {
            "new": sorted(new_hosts.keys() - old_hosts.keys()),
            "missing": sorted(old_hosts.keys() - new_hosts.keys()),
        },
        "ports": {"opened": [], "no_longer_open": [], "not_rechecked": []},
        "services": {"changed": []},
        "findings": {"new": [], "resolved": [], "changed": [], "unverified": []},
    }
    for address in sorted(old_hosts.keys() | new_hosts.keys()):
        a, b = old_hosts.get(address), new_hosts.get(address)
        if a is None or b is None:
            continue
        before_open, after_open = _open_ports(a), _open_ports(b)
        after_scanned = _scanned(b)
        for port in sorted(after_open.keys() - before_open.keys()):
            result["ports"]["opened"].append({"address": address, "port": port, "protocol": "tcp"})
        for port in sorted(before_open.keys() - after_open.keys()):
            entry = {"address": address, "port": port, "protocol": "tcp"}
            if port in after_scanned:
                result["ports"]["no_longer_open"].append({**entry, "now": _state_of(b, port)})
            else:
                result["ports"]["not_rechecked"].append(entry)
        svc_a, svc_b = _svc(a), _svc(b)
        for port in sorted(svc_a.keys() & svc_b.keys()):
            if svc_a[port] != svc_b[port]:
                result["services"]["changed"].append(
                    {
                        "address": address,
                        "port": port,
                        "before": dict(
                            zip(("service", "product", "version"), svc_a[port], strict=True)
                        ),
                        "after": dict(
                            zip(("service", "product", "version"), svc_b[port], strict=True)
                        ),
                    }
                )

    f_old = {
        f["finding_id"]: f
        for f in old.get("findings", [])
        if isinstance(f, dict) and "finding_id" in f
    }
    f_new = {
        f["finding_id"]: f
        for f in new.get("findings", [])
        if isinstance(f, dict) and "finding_id" in f
    }

    def brief(f: dict[str, Any]) -> dict[str, Any]:
        return {
            k: f.get(k)
            for k in ("finding_id", "rule_id", "title", "severity", "confidence", "asset", "port")
        }

    for fid in sorted(f_new.keys() - f_old.keys()):
        result["findings"]["new"].append(brief(f_new[fid]))
    for fid in sorted(f_old.keys() - f_new.keys()):
        finding = f_old[fid]
        rechecked = _was_rechecked(finding, _host_of(finding, new_hosts))
        bucket = "resolved" if rechecked else "unverified"
        result["findings"][bucket].append(brief(finding))
    for fid in sorted(f_old.keys() & f_new.keys()):
        a_f, b_f = f_old[fid], f_new[fid]
        if (a_f.get("severity"), a_f.get("confidence")) != (
            b_f.get("severity"),
            b_f.get("confidence"),
        ):
            result["findings"]["changed"].append(
                {
                    **brief(b_f),
                    "before": {
                        "severity": a_f.get("severity"),
                        "confidence": a_f.get("confidence"),
                    },
                    "after": {"severity": b_f.get("severity"), "confidence": b_f.get("confidence")},
                    "direction": "worse"
                    if SEVERITY_RANK.get(str(b_f.get("severity")), 9)
                    < SEVERITY_RANK.get(str(a_f.get("severity")), 9)
                    else "better-or-same",
                }
            )
    result["summary"] = {
        "ports_opened": len(result["ports"]["opened"]),
        "ports_no_longer_open": len(result["ports"]["no_longer_open"]),
        "ports_not_rechecked": len(result["ports"]["not_rechecked"]),
        "services_changed": len(result["services"]["changed"]),
        "findings_new": len(result["findings"]["new"]),
        "findings_resolved": len(result["findings"]["resolved"]),
        "findings_changed": len(result["findings"]["changed"]),
        "findings_unverified": len(result["findings"]["unverified"]),
    }
    return result


def compare_files(before: Path, after: Path) -> dict[str, Any]:
    return compare_reports(load_report(before), load_report(after))
