from __future__ import annotations

import socket

import pytest

from probequill.errors import ResolutionError, ScopeError
from probequill.models import Endpoint
from probequill.net import ScanContext, open_tcp
from probequill.scope import Scope, normalize_host


def test_requires_explicit_authorization():
    with pytest.raises(ScopeError, match="Authorization"):
        Scope(["127.0.0.1"], authorized=False)
    with pytest.raises(ScopeError, match="allow"):
        Scope([], authorized=True)


def test_allowed_local_ip():
    endpoint = Scope(["127.0.0.1/32"], authorized=True).resolve("127.0.0.1")
    assert endpoint.address == "127.0.0.1"
    assert endpoint.family == socket.AF_INET


def test_rejects_out_of_scope():
    with pytest.raises(ScopeError, match="outside"):
        Scope(["127.0.0.2"], authorized=True).resolve("127.0.0.1")


@pytest.mark.parametrize("wildcard", ["0.0.0.0/0", "::/0"])
def test_rejects_wildcard_scope(wildcard):
    with pytest.raises(ScopeError, match="wildcard"):
        Scope([wildcard], authorized=True)


@pytest.mark.parametrize("bad", ["http://localhost/path", "a/b", "user@host", "", "x..y"])
def test_rejects_urls_paths_and_garbage(bad):
    with pytest.raises(ScopeError):
        normalize_host(bad)


def test_normalizes_ipv6_and_brackets():
    assert normalize_host("[::1]") == "::1"
    assert normalize_host("0:0:0:0:0:0:0:1") == "::1"
    assert normalize_host("Example.TEST.") == "example.test"


def _answers(*addresses):
    def fake(*_args, **_kwargs):
        return [
            (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0))
            for a in addresses
        ]

    return fake


def test_name_resolution_selects_allowed_address(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _answers("198.51.100.6", "127.0.0.1"))
    endpoint = Scope(["127.0.0.0/8"], authorized=True).resolve("example.test")
    assert endpoint.address == "127.0.0.1"


def test_dns_answer_is_pinned_against_rebinding(monkeypatch):
    """A later lookup of the same name must not move the scan to a new address."""
    scope = Scope(["lab.example.test"], authorized=True)
    monkeypatch.setattr(socket, "getaddrinfo", _answers("127.0.0.1"))
    first = scope.resolve("lab.example.test")
    monkeypatch.setattr(socket, "getaddrinfo", _answers("203.0.113.66"))
    second = scope.resolve("lab.example.test")
    assert first == second
    assert second.address == "127.0.0.1"
    with pytest.raises(ScopeError):
        scope.check_address("203.0.113.66")


def test_hostname_allowlist_approves_only_pinned_address(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _answers("127.0.0.5"))
    scope = Scope(["app.example.test"], authorized=True)
    endpoint = scope.resolve("app.example.test")
    scope.check_address(endpoint.address)
    with pytest.raises(ScopeError):
        scope.check_address("127.0.0.6")


def test_unresolvable_host_is_resolution_error(monkeypatch):
    def fail(*_a, **_k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(ResolutionError, match="Cannot resolve"):
        Scope(["missing.example.test"], authorized=True).resolve("missing.example.test")


def test_connection_layer_enforces_scope_before_connect():
    """Even a hand-made Endpoint cannot be dialed if its IP is outside the scope."""
    ctx = ScanContext(scope=Scope(["127.0.0.2"], authorized=True), timeout=0.5)
    rogue = Endpoint("127.0.0.1", "127.0.0.1", socket.AF_INET)
    with pytest.raises(ScopeError, match="blocked"):
        open_tcp(rogue, 80, ctx)
