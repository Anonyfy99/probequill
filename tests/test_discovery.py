from __future__ import annotations

import errno

import pytest

import probequill.discovery as discovery_module
from probequill.discovery import discover_hosts, discover_one
from probequill.errors import UsageError
from probequill.models import Endpoint
from probequill.net import ConnectOutcome, classify_error
from tests.conftest import LOCAL


@pytest.fixture
def no_icmp(monkeypatch):
    """Exercise the TCP fallback used where ICMP is blocked or not permitted."""
    monkeypatch.setattr(discovery_module, "ping", lambda *_a: None)


pytestmark = pytest.mark.usefixtures("no_icmp")


def test_up_when_port_open(local_http):
    status = discover_one(LOCAL, ports=(local_http,))
    assert status.state == "up" and str(local_http) in status.evidence


def test_up_when_port_refused(closed_port):
    """An RST proves a live host even though the port is closed."""
    status = discover_one(LOCAL, ports=(closed_port,))
    assert status.state == "up" and "refused" in status.evidence


def test_silence_is_unknown_not_down(blackhole_port):
    status = discover_one(LOCAL, ports=(blackhole_port,), timeout=0.3)
    assert status.state == "unknown"
    assert "down" not in status.state


def test_unreachable_is_reported_from_local_stack(monkeypatch):
    unreachable = classify_error(OSError(errno.EHOSTUNREACH, "No route to host"))
    monkeypatch.setattr(discovery_module, "probe_tcp", lambda *_a: (unreachable, 1))
    status = discover_one(LOCAL, ports=(80, 443))
    assert status.state == "unreachable"


def test_input_order_preserved(local_http, closed_port, monkeypatch):
    statuses = discover_hosts([LOCAL, LOCAL], ports=(local_http,))
    assert [s.state for s in statuses] == ["up", "up"]


def test_limits():
    with pytest.raises(UsageError):
        discover_one(LOCAL, ports=())
    with pytest.raises(UsageError):
        discover_hosts([LOCAL], workers=0)


def test_outcome_type_is_used(monkeypatch):
    monkeypatch.setattr(
        discovery_module, "probe_tcp", lambda *_a: (ConnectOutcome("open", "ok", 1.0), 1)
    )
    assert discover_one(LOCAL, ports=(1,)).latency_ms == 1.0


def test_icmp_reply_is_enough(monkeypatch):
    monkeypatch.setattr(discovery_module, "ping", lambda *_a: 1.5)
    monkeypatch.setattr(discovery_module, "probe_tcp", lambda *_a: pytest.fail("not needed"))
    status = discover_one(LOCAL, ports=(1,))
    assert status.state == "up" and status.latency_ms == 1.5 and "ICMP" in status.evidence


def test_neighbour_cache_upgrades_a_silent_host(monkeypatch):
    """A firewalled device that answered ARP is up, and the evidence says so."""
    silent = classify_error(TimeoutError("timed out"))
    target = Endpoint("10.9.9.9", "10.9.9.9", LOCAL.family)
    monkeypatch.setattr(discovery_module, "probe_tcp", lambda *_a: (silent, 1))
    monkeypatch.setattr(
        discovery_module, "neighbor_table", lambda: {"10.9.9.9": "00:11:22:33:44:55"}
    )
    (status,) = discover_hosts([target], ports=(80,))
    assert status.state == "up" and "00:11:22:33:44:55" in status.evidence
    monkeypatch.setattr(discovery_module, "neighbor_table", dict)
    (status,) = discover_hosts([target], ports=(80,))
    assert status.state == "unknown"


def test_progress_is_reported_per_host(local_http):
    seen = []
    discover_hosts([LOCAL, LOCAL, LOCAL], ports=(local_http,), progress=lambda *a: seen.append(a))
    assert len(seen) == 3
