from __future__ import annotations

import socket

import pytest

from probequill.errors import UsageError
from probequill.models import Endpoint
from probequill.net import ScanContext
from probequill.scope import Scope
from probequill.web import WebTargetError, extract_title, inspect_http, parse_cookie, parse_http_url
from tests.conftest import LOCAL


def test_url_parsing():
    assert parse_http_url("https://example.test:8443/status") == (
        "https",
        "example.test",
        8443,
        "/status",
    )
    assert parse_http_url("http://[::1]/") == ("http", "::1", 80, "/")


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@example.com",
        "http://example.com/?token=secret",
        "ftp://example.com",
        "https://example.com/#secret",
        "localhost:8000",
        "http://example.com:99999/",
    ],
)
def test_bad_urls(url):
    with pytest.raises(WebTargetError):
        parse_http_url(url)


def test_cookie_parsing_drops_values():
    cookie = parse_cookie("sid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=60")
    assert cookie == {
        "name": "sid",
        "secure": True,
        "httponly": True,
        "samesite": "strict",
        "domain": None,
        "path": "/",
        "persistent": True,
    }
    assert "abc123" not in repr(cookie)


def test_title_extraction():
    assert extract_title(b"<html><TITLE> A &amp; B\n</TITLE>") == "A & B"
    assert extract_title(b"no title") is None


def test_headers_title_cookies_without_values(local_http):
    result = inspect_http(LOCAL, "http", local_http)
    assert result.status == 200 and result.title == "Test & Page"
    assert result.headers["server"] == "Local-Test/1.0"
    assert result.cookies[0]["name"] == "session" and not result.cookies[0]["httponly"]
    assert "SECRET_VALUE" not in repr(result)


def test_redirect_out_of_scope_is_recorded_not_followed(local_http):
    ctx = ScanContext(scope=Scope(["127.0.0.1"], authorized=True), timeout=2)
    result = inspect_http(LOCAL, "http", local_http, path="/redirect", ctx=ctx)
    assert result.status == 302 and result.redirect_present
    assert result.redirect_blocked == "out-of-scope"
    assert result.redirects[0].in_scope is False


def test_cross_host_redirect_not_followed_without_scope(local_http):
    result = inspect_http(LOCAL, "http", local_http, path="/redirect")
    assert result.redirect_blocked == "cross-host"


def test_same_host_redirect_followed(local_http):
    result = inspect_http(LOCAL, "http", local_http, path="/hop")
    assert result.status == 301 and result.final_status == 200
    assert result.final_url.endswith("/final") and result.redirect_blocked is None


def test_redirect_loop_is_bounded(local_http):
    result = inspect_http(LOCAL, "http", local_http, path="/loop", max_redirects=3)
    assert result.redirect_blocked == "too-many-redirects"
    assert len(result.redirects) == 3


def test_no_follow_option(local_http):
    result = inspect_http(LOCAL, "http", local_http, path="/hop", follow_redirects=False)
    assert result.redirects == [] and result.final_url == result.url


def test_response_size_is_bounded(local_http):
    ctx = ScanContext(timeout=2, max_response_bytes=4096)
    result = inspect_http(LOCAL, "http", local_http, path="/big", ctx=ctx)
    assert result.body_bytes == 4096 and result.body_truncated
    assert result.title == "Big"


def test_self_signed_https_headers_still_inspected(tls_server, self_signed):
    cert, key = self_signed
    port = tls_server(cert, key)
    result = inspect_http(LOCAL, "https", port)
    assert result.status == 200 and result.tls_verified is False


def test_proxy_environment_is_ignored(local_http, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://203.0.113.1:9")
    monkeypatch.setenv("http_proxy", "http://203.0.113.1:9")
    assert inspect_http(LOCAL, "http", local_http).status == 200


def test_scope_blocks_unapproved_endpoint(local_http):
    ctx = ScanContext(scope=Scope(["127.0.0.2"], authorized=True), timeout=1)
    result = inspect_http(LOCAL, "http", local_http, ctx=ctx)
    assert result.error and "Scope" in result.error


def test_connection_failure_is_reported(closed_port):
    result = inspect_http(LOCAL, "http", closed_port)
    assert result.status is None and "ConnectionRefusedError" in (result.error or "")


def test_invalid_arguments():
    with pytest.raises(UsageError):
        inspect_http(LOCAL, "ftp", 80)
    with pytest.raises(UsageError):
        inspect_http(Endpoint("x", "127.0.0.1", socket.AF_INET), "http", 80, path="no-slash")
