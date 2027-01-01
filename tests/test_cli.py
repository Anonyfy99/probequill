"""CLI behaviour: help, exit codes, JSON mode, options, aliases, config files."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from probequill import __version__
from probequill.cli import app

runner = CliRunner()


def invoke(*args: str):
    return runner.invoke(app, list(args))


def test_help_version_and_every_command_help():
    assert invoke("--help").exit_code == 0
    result = invoke("--version")
    assert result.exit_code == 0 and __version__ in result.output
    for command in (
        "scan",
        "discover",
        "map",
        "services",
        "fingerprint",
        "assess",
        "udp",
        "web",
        "tls",
        "report",
        "compare",
        "diff",
        "import-nmap",
        "profiles",
        "doctor",
        "lab",
        "export",
    ):
        assert invoke(command, "--help").exit_code == 0, command


def test_doctor_text_and_json(tmp_path):
    result = invoke("doctor", "--output-dir", str(tmp_path))
    assert result.exit_code == 0 and "ProbeQuill" in result.output
    data = json.loads(invoke("doctor", "--json", "--output-dir", str(tmp_path)).output)
    names = {c["check"] for c in data["checks"]}
    assert {"Python >= 3.11", "IPv4 loopback TCP", "Report directory writable"} <= names


def test_requires_authorization(tmp_path):
    result = invoke("scan", "127.0.0.1", "-p", "1", "-o", str(tmp_path))
    assert result.exit_code == 3
    assert "Authorization" in result.output


def test_out_of_scope_rejected(tmp_path):
    result = invoke(
        "scan", "127.0.0.1", "--allow", "127.0.0.2", "--authorized", "-o", str(tmp_path)
    )
    assert result.exit_code == 3 and "outside" in result.output


def test_cidr_requires_explicit_allow(tmp_path):
    result = invoke("scan", "127.0.0.0/30", "--authorized", "-o", str(tmp_path))
    assert result.exit_code == 3 and "--allow" in result.output


def test_target_cidr_cannot_widen_scope(tmp_path):
    result = invoke(
        "map", "127.0.0.0/30", "--authorized", "--allow", "127.0.0.1", "-o", str(tmp_path)
    )
    assert result.exit_code == 3 and "outside" in result.output


def test_invalid_ports_are_usage_errors(tmp_path):
    for spec in ("abc", "1-5000", "all"):
        result = invoke("scan", "127.0.0.1", "-p", spec, "--authorized", "-o", str(tmp_path))
        assert result.exit_code == 2, spec
    assert not list(tmp_path.glob("*.json"))


def test_json_mode_errors_are_json(tmp_path):
    result = invoke("scan", "127.0.0.1", "-p", "abc", "--authorized", "--json")
    assert result.exit_code == 2
    assert json.loads(result.stdout)["type"] == "UsageError"


def test_scan_json_output_and_reports(tmp_path, local_http, closed_port):
    result = invoke(
        "scan",
        "127.0.0.1",
        "-p",
        f"{local_http},{closed_port}",
        "--authorized",
        "--json",
        "-o",
        str(tmp_path),
        "-f",
        "json,csv",
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    states = {p["port"]: p["state"] for p in data["hosts"][0]["ports"]}
    assert states == {local_http: "open", closed_port: "closed"}
    assert set(data["report_files"]) == {"json", "csv", "findings_csv"}
    audit = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [e["event"] for e in audit] == ["started", "completed"]
    assert audit[0]["run_id"] == audit[1]["run_id"] == data["run_id"]


def test_quiet_mode_prints_only_paths(tmp_path, local_http):
    result = invoke(
        "scan", "127.0.0.1", "-p", str(local_http), "--authorized", "-q", "-o", str(tmp_path)
    )
    assert result.exit_code == 0
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert all(line.startswith(("JSON:", "HTML:")) for line in lines)


def test_no_report_writes_no_files(tmp_path, local_http):
    result = invoke(
        "scan",
        "127.0.0.1",
        "-p",
        str(local_http),
        "--authorized",
        "--no-report",
        "-o",
        str(tmp_path),
    )
    assert result.exit_code == 0
    assert not list(tmp_path.glob("*.json"))


def test_unresolvable_host_is_runtime_error(tmp_path, monkeypatch):
    import socket

    def fail(*_a, **_k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = invoke("scan", "nowhere.invalid", "--authorized", "-o", str(tmp_path))
    assert result.exit_code == 1 and "Cannot resolve" in result.output


def test_config_file_profile_and_scope(tmp_path, local_http):
    config = tmp_path / "probequill.toml"
    config.write_text(
        f'[scope]\nallow = ["127.0.0.1"]\n\n[profiles.mine]\nports = '
        f'"{local_http}"\nworkers = 2\nrate = 0\n',
        encoding="utf-8",
    )
    result = invoke(
        "scan",
        "127.0.0.1",
        "--config",
        str(config),
        "--profile",
        "mine",
        "--authorized",
        "--json",
        "--no-report",
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["config"]["workers"] == 2 and data["hosts"][0]["ports"][0]["state"] == "open"
    assert data["scope"] == ["127.0.0.1"]


def test_unknown_profile(tmp_path):
    result = invoke("scan", "127.0.0.1", "--profile", "nope", "--authorized", "-o", str(tmp_path))
    assert result.exit_code == 2 and "Unknown profile" in result.output


def test_profiles_command():
    result = invoke("profiles", "--json")
    assert result.exit_code == 0 and "gentle" in json.loads(result.stdout)


def test_fail_on_threshold(tmp_path, local_http):
    result = invoke(
        "assess",
        "127.0.0.1",
        "-p",
        str(local_http),
        "--authorized",
        "--no-report",
        "-q",
        "--fail-on",
        "low",
    )
    assert result.exit_code == 4
    result = invoke(
        "assess",
        "127.0.0.1",
        "-p",
        str(local_http),
        "--authorized",
        "--no-report",
        "-q",
        "--fail-on",
        "critical",
    )
    assert result.exit_code == 0


def test_v02_compatible_options(tmp_path, local_http):
    result = invoke(
        "map",
        "127.0.0.1",
        "--profile",
        "custom",
        "--ports",
        str(local_http),
        "--allow",
        "127.0.0.1",
        "--authorized",
        "--discover",
        "--version",
        "-o",
        str(tmp_path),
    )
    assert result.exit_code == 0, result.output
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["hosts"][0]["services"][0]["service"] == "http"
    result = invoke(
        "scan",
        "127.0.0.1",
        "-p",
        str(local_http),
        "--with-services",
        "--authorized",
        "--json",
        "--no-report",
    )
    assert json.loads(result.stdout)["hosts"][0]["services"][0]["service"] == "http"


def test_web_command_and_redirect_scope(tmp_path, local_http):
    result = invoke(
        "web", f"http://127.0.0.1:{local_http}/redirect", "--authorized", "--json", "--no-report"
    )
    assert result.exit_code == 0, result.output
    http = json.loads(result.stdout)["hosts"][0]["http"][0]
    assert http["status"] == 302 and http["redirect_blocked"] == "out-of-scope"
    bad = invoke("web", "http://user:pw@127.0.0.1/", "--authorized")
    assert bad.exit_code == 2


def test_tls_command_host_port_syntax(tmp_path, tls_server, self_signed):
    cert, key = self_signed
    port = tls_server(cert, key, http=False)
    result = invoke(
        "tls", f"127.0.0.1:{port}", "--authorized", "--json", "--no-report", "--no-legacy-tls"
    )
    assert result.exit_code == 0, result.output
    tls = json.loads(result.stdout)["hosts"][0]["tls"][0]
    assert tls["self_signed"] is True and tls["legacy_protocols"] == {}


def test_discover_and_udp_commands(tmp_path, local_http, closed_port):
    result = invoke(
        "discover",
        "127.0.0.1",
        "--discovery-ports",
        str(local_http),
        "--authorized",
        "--json",
        "--no-report",
    )
    assert result.exit_code == 0
    host = json.loads(result.stdout)["hosts"][0]
    assert host["discovery"]["state"] == "up" and host["ports"] == []
    result = invoke(
        "udp", "127.0.0.1", "-p", str(closed_port), "--authorized", "--json", "--no-report"
    )
    assert json.loads(result.stdout)["hosts"][0]["udp"][0]["state"] == "closed"


def test_report_and_export_commands(tmp_path, local_http):
    invoke(
        "scan",
        "127.0.0.1",
        "-p",
        str(local_http),
        "--authorized",
        "-q",
        "-o",
        str(tmp_path),
        "-f",
        "json",
    )
    source = next(tmp_path.glob("*.json"))
    result = invoke("report", str(source), "-f", "all")
    assert result.exit_code == 0, result.output
    assert len(list(tmp_path.glob("*_rendered.*"))) == 5
    result = invoke("report", str(source), "-f", "xml", "--out", str(tmp_path / "one.xml"))
    assert result.exit_code == 0 and (tmp_path / "one.xml").exists()
    result = invoke("export", str(source), "-f", "csv", "--out", str(tmp_path / "e.csv"))
    assert result.exit_code == 0 and (tmp_path / "e.csv").read_text().startswith("target,")
    missing = invoke("report", str(tmp_path / "missing.json"))
    assert missing.exit_code == 2


def test_import_nmap_cli(tmp_path):
    from pathlib import Path

    xml = Path(__file__).parent / "data" / "nmap-lab.xml"
    out = tmp_path / "nmap.json"
    result = invoke("import-nmap", str(xml), "--out", str(out))
    assert result.exit_code == 0 and "1 hosts" in result.output
    assert json.loads(out.read_text())["schema_version"] == 3
