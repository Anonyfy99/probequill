from __future__ import annotations

from probequill.compare import compare_reports


def report(ports, *, scanned="1-1024", services=(), findings=(), run="a"):
    return {
        "schema_version": 3,
        "run_id": run,
        "started_at": run,
        "hosts": [
            {
                "target": "h",
                "address": "10.0.0.5",
                "tcp_ports_scanned": scanned,
                "ports": [{"port": p, "state": s, "reason": ""} for p, s in ports],
                "services": [
                    {"port": p, "service": n, "product": pr, "version": v}
                    for p, n, pr, v in services
                ],
            }
        ],
        "findings": [
            {
                "finding_id": i,
                "rule_id": i.split("-x")[0],
                "title": i,
                "severity": sev,
                "confidence": "high",
                "asset": "h (10.0.0.5)",
                "port": port,
            }
            for i, sev, port in findings
        ],
    }


def test_opened_and_no_longer_open_ports():
    before = report([(22, "open"), (80, "open")])
    after = report([(22, "open"), (443, "open"), (80, "unknown")], run="b")
    diff = compare_reports(before, after)
    assert diff["ports"]["opened"] == [{"address": "10.0.0.5", "port": 443, "protocol": "tcp"}]
    assert diff["ports"]["no_longer_open"][0] == {
        "address": "10.0.0.5",
        "port": 80,
        "protocol": "tcp",
        "now": "unknown",
    }


def test_port_outside_newer_scan_is_not_rechecked_not_closed():
    before = report([(8080, "open")], scanned="8080")
    after = report([(22, "open")], scanned="22", run="b")
    diff = compare_reports(before, after)
    assert diff["ports"]["no_longer_open"] == []
    assert diff["ports"]["not_rechecked"][0]["port"] == 8080


def test_omitted_closed_port_counts_as_closed():
    before = report([(80, "open")], scanned="1-2000")
    after = report([], scanned="1-2000", run="b")  # closed ports omitted in large scans
    assert compare_reports(before, after)["ports"]["no_longer_open"][0]["now"] == "closed"


def test_service_version_change():
    before = report([(22, "open")], services=[(22, "ssh", "OpenSSH", "8.9p1")])
    after = report([(22, "open")], services=[(22, "ssh", "OpenSSH", "9.6p1")], run="b")
    change = compare_reports(before, after)["services"]["changed"][0]
    assert change["before"]["version"] == "8.9p1" and change["after"]["version"] == "9.6p1"


def test_findings_new_resolved_changed_unverified():
    before = report(
        [(443, "open")],
        scanned="443",
        findings=[("A-x1", "low", 443), ("B-x2", "medium", 443), ("C-x3", "low", 8443)],
    )
    after = report(
        [(443, "open")],
        scanned="443",
        run="b",
        findings=[("B-x2", "high", 443), ("D-x4", "low", 443)],
    )
    diff = compare_reports(before, after)
    assert [f["finding_id"] for f in diff["findings"]["new"]] == ["D-x4"]
    assert [f["finding_id"] for f in diff["findings"]["resolved"]] == ["A-x1"]
    assert [f["finding_id"] for f in diff["findings"]["unverified"]] == ["C-x3"]
    changed = diff["findings"]["changed"][0]
    assert changed["direction"] == "worse" and changed["after"]["severity"] == "high"
    assert diff["summary"]["findings_new"] == 1


def test_host_changes():
    before = report([(22, "open")])
    after = {"schema_version": 3, "hosts": [], "findings": []}
    assert compare_reports(before, after)["hosts"]["missing"] == ["10.0.0.5"]
