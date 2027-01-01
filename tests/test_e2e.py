"""The documented end-to-end workflow, executed against the local lab (loopback only).

Mirrors docs/usage.md: connect, detect, identify, check HTTP, report (JSON/HTML), compare,
handle an unreachable port, reject an out-of-scope target.
"""

from __future__ import annotations

import json
import socket
import time
from html.parser import HTMLParser

from typer.testing import CliRunner

from probequill.cli import app

runner = CliRunner()


class _Checker(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)


def test_full_workflow_against_lab(lab, tmp_path):
    p = lab.ports
    port_spec = f"{p['http']}-{p['redis_emulator']}"
    first = runner.invoke(
        app,
        [
            "assess",
            "127.0.0.1",
            "-p",
            port_spec,
            "--udp-ports",
            str(p["dns_udp_emulator"]),
            "--udp-all-probes",
            "--authorized",
            "-o",
            str(tmp_path / "a"),
            "-f",
            "all",
            "-q",
        ],
    )
    assert first.exit_code == 0, first.output
    report = json.loads(next((tmp_path / "a").glob("*.json")).read_text())  # 6. valid JSON
    host = report["hosts"][0]

    # 1-2. connected and detected every open TCP port
    assert {x["port"] for x in host["ports"] if x["state"] == "open"} == set(
        range(p["http"], p["redis_emulator"] + 1)
    )
    # 3. identified services from evidence
    services = {s["port"]: s for s in host["services"]}
    assert services[p["http"]]["service"] == "http"
    assert services[p["https"]]["service"] == "https" and services[p["https"]]["tls"]
    assert services[p["ssh_emulator"]]["product"] == "OpenSSH"
    assert services[p["redis_emulator"]]["version"] == "7.2.4"
    assert host["udp"][0]["state"] == "open" and host["udp"][0]["service"] == "dns"
    # 4. HTTP and TLS configuration checks
    http = {h["port"]: h for h in host["http"]}
    assert http[p["http"]]["title"] == "Lab Intranet Portal"
    assert http[p["http_redirect_https"]]["final_url"].startswith("https://")
    assert http[p["http_redirect_out_of_scope"]]["redirect_blocked"] == "out-of-scope"
    tls = host["tls"][0]
    assert tls["self_signed"] and tls["hostname_match"] is False
    rules = {f["rule_id"] for f in report["findings"]}
    assert {
        "PQ-HTTP-002",
        "PQ-HTTP-010",
        "PQ-HTTP-020",
        "PQ-HTTP-023",
        "PQ-TLS-003",
        "PQ-TLS-004",
        "PQ-SVC-003",
    } <= rules
    # 5/7. HTML report exists and parses
    html_text = next((tmp_path / "a").glob("*.html")).read_text()
    checker = _Checker()
    checker.feed(html_text)
    assert "table" in checker.tags and "Lab Intranet Portal" in html_text
    for suffix in ("csv", "findings.csv", "xml"):
        assert list((tmp_path / "a").glob(f"*.{suffix}"))

    # 8. compare with a second assessment after a real change (new listener)
    extra = socket.socket()
    extra.bind(("127.0.0.1", p["redis_emulator"] + 2))
    extra.listen(4)
    try:
        time.sleep(0.1)
        second = runner.invoke(
            app,
            [
                "assess",
                "127.0.0.1",
                "-p",
                f"{port_spec},{p['redis_emulator'] + 2}",
                "--authorized",
                "-o",
                str(tmp_path / "b"),
                "-f",
                "json",
                "-q",
            ],
        )
        assert second.exit_code == 0, second.output
    finally:
        extra.close()
    a_path = next((tmp_path / "a").glob("*.json"))
    b_path = next((tmp_path / "b").glob("*.json"))
    diff = runner.invoke(app, ["compare", str(a_path), str(b_path), "--json"])
    assert diff.exit_code == 0
    changes = json.loads(diff.stdout)
    assert changes["ports"]["opened"][0]["port"] == p["redis_emulator"] + 2
    assert changes["findings"]["resolved"] == []

    # 9. unreachable/closed target handled gracefully
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        unused = probe.getsockname()[1]
    closed = runner.invoke(
        app, ["assess", "127.0.0.1", "-p", str(unused), "--authorized", "--json", "--no-report"]
    )
    assert closed.exit_code == 0
    assert json.loads(closed.stdout)["hosts"][0]["ports"][0]["state"] == "closed"

    # 10. out-of-scope target rejected before any connection
    rejected = runner.invoke(
        app,
        ["assess", "127.0.0.2", "--allow", "127.0.0.1", "--authorized", "-o", str(tmp_path / "c")],
    )
    assert rejected.exit_code == 3
    assert not (tmp_path / "c").exists()
