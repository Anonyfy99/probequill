from __future__ import annotations

import socket
import threading
import time

import pytest

import probequill.scanner as scanner_module
from probequill.errors import UsageError
from probequill.models import Endpoint
from probequill.net import ConnectOutcome, ScanContext
from probequill.scanner import (
    compact_ports,
    expand_compact,
    parse_ports,
    scan_one,
    scan_ports,
    scan_targets,
)
from tests.conftest import LOCAL, requires_ipv6


def test_port_parsing():
    assert parse_ports("80,443,8000-8002,80") == [80, 443, 8000, 8001, 8002]
    assert 80 in parse_ports("top")
    assert parse_ports("web") == [80, 443, 8000, 8080, 8443]
    assert len(parse_ports("top100")) >= 100
    assert parse_ports("web,22") == [22, 80, 443, 8000, 8080, 8443]


@pytest.mark.parametrize("bad", ["", "abc", "0", "65536", "99-12", "1-1025", "80;rm", "1-2-3"])
def test_bad_port_spec(bad):
    with pytest.raises(UsageError):
        parse_ports(bad)


def test_full_range_requires_opt_in():
    with pytest.raises(UsageError, match="full-ports"):
        parse_ports("all")
    assert len(parse_ports("all", max_ports=65535)) == 65535
    assert len(parse_ports("1-65535", max_ports=65535)) == 65535


def test_compact_round_trip():
    ports = [1, 2, 3, 80, 443, 444, 8080]
    assert compact_ports(ports) == "1-3,80,443-444,8080"
    assert expand_compact(compact_ports(ports)) == set(ports)


def test_open_closed_and_timeout_states(local_http, closed_port, blackhole_port):
    ctx = ScanContext(timeout=0.3, retries=0)
    results = scan_targets([LOCAL], [blackhole_port, closed_port, local_http], ctx, workers=4)
    by_port = {r.port: r for r in results["127.0.0.1"]}
    assert by_port[local_http].state == "open"
    assert by_port[closed_port].state == "closed"
    assert by_port[blackhole_port].state == "unknown"
    assert "timeout" in by_port[blackhole_port].reason.lower()
    assert [r.port for r in results["127.0.0.1"]] == sorted(by_port)  # deterministic order


def test_v02_compatible_scan_ports(local_http):
    result = scan_ports(LOCAL, [local_http], workers=1)
    assert result[0].state == "open"
    assert scan_one(LOCAL, local_http).state == "open"


def test_limits():
    with pytest.raises(UsageError):
        scan_ports(LOCAL, [80], workers=100)
    with pytest.raises(UsageError):
        scan_ports(LOCAL, [80], timeout=0)
    with pytest.raises(UsageError):
        scan_ports(LOCAL, [0])


def test_concurrency_never_exceeds_worker_ceiling(monkeypatch):
    active = 0
    peak = 0
    lock = threading.Lock()

    def fake_probe(endpoint, port, ctx):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.01)
        with lock:
            active -= 1
        return ConnectOutcome("closed", "fake", 0.1), 1

    monkeypatch.setattr(scanner_module, "probe_tcp", fake_probe)
    ctx = ScanContext(timeout=1)
    results = scan_targets([LOCAL], list(range(1, 301)), ctx, workers=5)
    assert len(results["127.0.0.1"]) == 300
    assert peak <= 5


def test_large_scans_keep_bounded_number_of_futures(monkeypatch):
    submitted_pending = []
    original_submit = scanner_module.ThreadPoolExecutor.submit

    def fake_probe(endpoint, port, ctx):
        return ConnectOutcome("closed", "fake", 0.0), 1

    monkeypatch.setattr(scanner_module, "probe_tcp", fake_probe)
    counter = {"live": 0}

    def tracking_submit(self, fn, *args, **kwargs):
        future = original_submit(self, fn, *args, **kwargs)
        counter["live"] += 1
        submitted_pending.append(counter["live"])
        future.add_done_callback(lambda _f: counter.__setitem__("live", counter["live"] - 1))
        return future

    monkeypatch.setattr(scanner_module.ThreadPoolExecutor, "submit", tracking_submit)
    ctx = ScanContext(timeout=1)
    results = scan_targets([LOCAL], list(range(1, 20001)), ctx, workers=8)
    assert len(results["127.0.0.1"]) == 20000
    assert max(submitted_pending) <= 2 * 8 + 1


def test_multi_host_results_are_grouped_and_sorted(local_http):
    other = Endpoint("127.0.0.2", "127.0.0.2", socket.AF_INET)
    ctx = ScanContext(timeout=0.5, retries=0)
    results = scan_targets([LOCAL, other], [local_http, 1], ctx, workers=4)
    assert set(results) == {"127.0.0.1", "127.0.0.2"}
    assert [r.port for r in results["127.0.0.1"]] == sorted([local_http, 1])
    assert next(r for r in results["127.0.0.1"] if r.port == local_http).state == "open"


def test_cancellation_returns_partial_results(monkeypatch):
    ctx = ScanContext(timeout=1)

    def fake_probe(endpoint, port, context):
        if port == 50:
            context.cancel.set()
        time.sleep(0.001)
        return ConnectOutcome("closed", "fake", 0.1), 1

    monkeypatch.setattr(scanner_module, "probe_tcp", fake_probe)
    results = scan_targets([LOCAL], list(range(1, 5001)), ctx, workers=4)
    assert ctx.cancel.is_set()
    assert 0 < len(results["127.0.0.1"]) < 5000


def test_scope_guard_blocks_scan_of_unapproved_address():
    from probequill.scope import Scope

    ctx = ScanContext(scope=Scope(["127.0.0.9"], authorized=True), timeout=0.5)
    with pytest.raises(Exception, match="outside the authorized scope"):
        scan_targets([LOCAL], [80], ctx, workers=1)


@requires_ipv6
def test_ipv6_loopback_open_port():
    server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    server.bind(("::1", 0))
    server.listen(4)
    port = server.getsockname()[1]
    endpoint = Endpoint("::1", "::1", socket.AF_INET6)
    try:
        result = scan_ports(endpoint, [port], workers=1)
        assert result[0].state == "open"
    finally:
        server.close()
