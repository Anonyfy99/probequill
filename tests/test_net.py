from __future__ import annotations

import errno
import socket
import threading
import time

import pytest

from probequill.errors import ScanCancelled
from probequill.net import RateLimiter, ScanContext, classify_error, open_tcp, probe_tcp
from tests.conftest import LOCAL


@pytest.mark.parametrize(
    ("exc", "state", "fragment"),
    [
        (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), "closed", "refused"),
        (TimeoutError("timed out"), "unknown", "timeout"),
        (OSError(errno.EHOSTUNREACH, "no route"), "unknown", "unreachable"),
        (OSError(errno.ENETUNREACH, "net"), "unknown", "unreachable"),
        (OSError(errno.EACCES, "denied"), "unknown", "local policy"),
        (OSError(errno.EAGAIN, "again"), "unknown", "Transient"),
    ],
)
def test_error_classification(exc, state, fragment):
    outcome = classify_error(exc)
    assert outcome.state == state
    assert fragment.lower() in outcome.reason.lower()


def test_timeout_is_never_closed():
    assert classify_error(TimeoutError()).state != "closed"
    assert classify_error(TimeoutError()).state == "unknown"


def test_rate_limiter_enforces_rate():
    limiter = RateLimiter(50, burst=1)
    started = time.monotonic()
    for _ in range(11):
        limiter.acquire()
    elapsed = time.monotonic() - started
    assert elapsed >= 0.18  # 10 waits at 50/s = 0.2s (small scheduling tolerance)


def test_rate_limiter_unlimited_is_instant():
    limiter = RateLimiter(0)
    started = time.monotonic()
    for _ in range(1000):
        limiter.acquire()
    assert time.monotonic() - started < 0.1


def test_cancelled_context_refuses_new_connections():
    ctx = ScanContext(timeout=0.5)
    ctx.cancel.set()
    with pytest.raises(ScanCancelled):
        open_tcp(LOCAL, 9, ctx)


def test_rate_limiter_wait_is_cancellable():
    ctx = ScanContext(timeout=0.5, rate=0.5)
    ctx.limiter.acquire()  # consume the single token
    threading.Timer(0.1, ctx.cancel.set).start()
    started = time.monotonic()
    with pytest.raises(ScanCancelled):
        ctx.limiter.acquire(ctx.cancel)
    assert time.monotonic() - started < 1.0


def test_probe_open_and_closed(local_http, closed_port):
    ctx = ScanContext(timeout=1.0)
    outcome, attempts = probe_tcp(LOCAL, local_http, ctx)
    assert outcome.state == "open" and attempts == 1 and outcome.latency_ms is not None
    outcome, attempts = probe_tcp(LOCAL, closed_port, ctx)
    assert outcome.state == "closed" and attempts == 1  # refusals are not retried


def test_timeouts_are_retried_and_counted(blackhole_port):
    ctx = ScanContext(timeout=0.3, retries=2)
    outcome, attempts = probe_tcp(LOCAL, blackhole_port, ctx)
    assert outcome.state == "unknown" and outcome.timed_out
    assert attempts == 3
    assert ctx.stats.tcp_timeouts == 3 and ctx.stats.tcp_retries == 2


def test_invalid_context_values():
    with pytest.raises(ValueError):
        ScanContext(timeout=0)
    with pytest.raises(ValueError):
        ScanContext(retries=9)


def test_loopback_self_connection_is_not_open(monkeypatch):
    """Reproduce a real TCP self-connect: bind the client to the destination port first."""
    import probequill.net as net

    with socket.socket() as finder:
        finder.bind(("127.0.0.1", 0))
        port = finder.getsockname()[1]
    original_socket = socket.socket

    def self_binding_socket(*args, **kwargs):
        sock = original_socket(*args, **kwargs)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))  # source port == destination port
        return sock

    monkeypatch.setattr(net.socket, "socket", self_binding_socket)
    outcome, _ = probe_tcp(LOCAL, port, ScanContext(timeout=1.0, retries=0))
    assert outcome.state == "closed"
    assert "self-connection" in outcome.reason


def test_refusal_is_reported_within_a_short_timeout(closed_port):
    """Windows needs about 2 s by default, which used to turn closed ports into 'unknown'."""
    outcome, attempts = probe_tcp(LOCAL, closed_port, ScanContext(timeout=0.5, retries=0))
    assert outcome.state == "closed" and attempts == 1 and outcome.latency_ms < 450


def test_silence_is_unknown_on_every_platform():
    """Stand-in for a dropped SYN, for systems where blackhole_port cannot produce one."""

    class Silent:
        def connect_tcp(self, _address, _port, _timeout):
            raise TimeoutError("timed out")

    ctx = ScanContext(timeout=0.1, retries=2, transport=Silent())
    outcome, attempts = probe_tcp(LOCAL, 9, ctx)
    assert outcome.state == "unknown" and outcome.timed_out
    assert attempts == 3 and ctx.stats.tcp_timeouts == 3
