from __future__ import annotations

import pytest

import probequill.engine as engine_module
from probequill.config import ScanOptions, load_config, resolve_options
from probequill.engine import run_assessment
from probequill.errors import ScanCancelled, UsageError
from probequill.net import ScanContext
from tests.conftest import LOCAL


def test_profile_precedence(tmp_path):
    config = {"profiles": {"lab": {"ports": "22", "workers": 3}}}
    opts = resolve_options("lab", config, {"workers": 5})
    assert opts.ports == "22" and opts.workers == 5
    assert resolve_options("gentle", {}, {}).rate == 20
    with pytest.raises(UsageError):
        resolve_options(None, {}, {"workers": 999})
    with pytest.raises(UsageError):
        resolve_options("bad", {"profiles": {"bad": {"nope": 1}}}, {})


def test_config_loading_errors(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text("not = [valid", encoding="utf-8")
    with pytest.raises(UsageError):
        load_config(bad)
    with pytest.raises(UsageError):
        load_config(tmp_path / "missing.toml")


def test_interrupted_assessment_is_marked_partial(monkeypatch, local_http):
    ctx = ScanContext(timeout=1)

    def cancel_during_identification(*_a, **_k):
        ctx.cancel.set()  # what Ctrl+C does
        raise ScanCancelled("stop")

    monkeypatch.setattr(engine_module, "fingerprint_service", cancel_during_identification)
    opts = ScanOptions(ports=str(local_http), services=True)
    result = run_assessment("scan", ["127.0.0.1"], [LOCAL], opts, ctx, [])
    assert result.status == "interrupted"
    assert result.hosts[0].ports[0].state == "open"  # earlier phase results kept
    assert "INTERRUPTED" in result.limitations[0]


def test_only_responsive_skips_unknown_hosts(blackhole_port):
    opts = ScanOptions(
        ports="80", discover=True, discovery_ports=str(blackhole_port), only_responsive=True
    )
    result = run_assessment(
        "map", ["127.0.0.1"], [LOCAL], opts, ScanContext(timeout=0.3, retries=0), []
    )
    host = result.hosts[0]
    assert host.discovery.state == "unknown" and host.scanned is False and host.ports == []


def test_large_scans_omit_closed_ports_but_record_count(local_http):
    opts = ScanOptions(ports="1-2000", full_ports=True, rate=0, workers=64, retries=0)
    result = run_assessment("scan", ["127.0.0.1"], [LOCAL], opts, ScanContext(timeout=0.5), [])
    host = result.hosts[0]
    assert host.closed_ports_omitted + len(host.ports) == 2000
    assert all(p.state != "closed" for p in host.ports)
    assert host.tcp_ports_scanned == "1-2000"
