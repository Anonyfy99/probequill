"""Bounded HTTP(S) inspection that always dials the pinned, scope-approved IP.

Safety properties:

* **No re-resolution, no proxies.** ``http.client`` normally resolves the hostname and honours
  nothing else; we go further and subclass the connection so ``connect()`` opens a socket through
  :func:`probequill.net.open_tcp` to the pinned address. Environment proxy variables are never
  consulted.
* **Scope-checked redirects.** Redirects are followed manually, one hop at a time (max 5). Each
  new host is passed through ``Scope.resolve``; out-of-scope or non-HTTP locations stop the chain
  and are recorded, never contacted.
* **Bounded.** Response bodies are capped (64 KiB by default), headers are truncated, and only
  the page title, content type, and size are kept. Cookie *values* are never stored.
"""

from __future__ import annotations

import html
import http.client
import re
import socket
import ssl
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from probequill.errors import ProbeQuillError, ScanCancelled, ScopeError, UsageError
from probequill.models import Endpoint, HTTPResult, RedirectHop
from probequill.net import ScanContext, default_context, hard_deadline, open_tcp

MAX_REDIRECTS = 5
MAX_HEADERS = 60
MAX_HEADER_VALUE = 300
MAX_COOKIES = 25
# A whole request may take at most this many times the per-read timeout.
DEADLINE_FACTOR = 3
USER_AGENT = "ProbeQuill/1.0 (authorized-assessment)"

# Headers summarised for display (all headers are retained, bounded).
CHECKED_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "server",
    "x-powered-by",
)


class WebTargetError(UsageError):
    """Invalid or unsupported URL."""


def parse_http_url(url: str) -> tuple[str, str, int, str]:
    """Allow only HTTP(S) URLs with no credentials, query strings, or fragments."""
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise WebTargetError(
            "Use a complete http:// or https:// URL",
            hint="Example: probequill web http://127.0.0.1:8000/",
        )
    if parsed.username is not None or parsed.password is not None:
        raise WebTargetError("Credentials in URLs are not supported")
    if parsed.query or parsed.fragment:
        raise WebTargetError("URL queries and fragments are not supported (avoid leaking tokens)")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise WebTargetError("Invalid TCP port in URL") from exc
    if not 1 <= port <= 65535:
        raise WebTargetError("Invalid TCP port")
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if "\r" in path or "\n" in path:
        raise WebTargetError("Invalid URL path")
    return parsed.scheme, parsed.hostname, port, path


def build_url(scheme: str, host: str, port: int, path: str = "/") -> str:
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{shown}{'' if port == default else f':{port}'}{path}"


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection whose socket comes from the scope-checked connection layer."""

    def __init__(self, endpoint: Endpoint, port: int, ctx: ScanContext, timeout: float) -> None:
        super().__init__(endpoint.host, port, timeout=timeout)
        self._endpoint = endpoint
        self._ctx = ctx

    def connect(self) -> None:
        self.sock = open_tcp(self._endpoint, self.port, self._ctx, self.timeout)


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    def __init__(
        self, endpoint: Endpoint, port: int, ctx: ScanContext, timeout: float, verify: bool
    ) -> None:
        super().__init__(endpoint, port, ctx, timeout)
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self._tls_context = context

    def connect(self) -> None:
        raw = open_tcp(self._endpoint, self.port, self._ctx, self.timeout)
        try:
            # Python sends no SNI for IP literals but still verifies them against IP SANs.
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self._endpoint.host)
        except BaseException:
            raw.close()
            raise


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in value else socket.AF_INET, value)
    except OSError:
        return False
    return True


def parse_cookie(raw_cookie: str) -> dict[str, Any]:
    """Extract name and security attributes. The value is deliberately discarded."""
    sections = raw_cookie.split(";")
    cookie_name = sections[0].split("=", 1)[0].strip()[:60]
    attributes: dict[str, str] = {}
    for section in sections[1:]:
        key, _, value = section.strip().partition("=")
        attributes[key.strip().lower()] = value.strip()
    same_site = attributes.get("samesite")
    return {
        "name": cookie_name,
        "secure": "secure" in attributes,
        "httponly": "httponly" in attributes,
        "samesite": same_site.lower() if same_site else None,
        "domain": attributes.get("domain") or None,
        "path": attributes.get("path") or None,
        "persistent": "expires" in attributes or "max-age" in attributes,
    }


_TITLE_OPEN = re.compile(rb"<title(?:\s[^<>]{0,200})?>", re.IGNORECASE)


def extract_title(body: bytes) -> str | None:
    # Two linear searches. A single "<title>(.*?)</title>" regex is quadratic on a hostile body.
    found = _TITLE_OPEN.search(body)
    if not found:
        return None
    end = body.lower().find(b"</title>", found.end())
    if end == -1:
        return None
    text = html.unescape(body[found.end() : end].decode("utf-8", errors="replace"))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:200] or None


def _request_once(
    endpoint: Endpoint,
    scheme: str,
    port: int,
    path: str,
    ctx: ScanContext,
    timeout: float,
    verify: bool,
    method: str,
) -> dict[str, Any]:
    conn: _PinnedHTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(endpoint, port, ctx, timeout, verify)
    else:
        conn = _PinnedHTTPConnection(endpoint, port, ctx, timeout)
    ctx.count("http_requests")
    try:
        conn.connect()
        assert conn.sock is not None
        with hard_deadline(conn.sock, timeout * DEADLINE_FACTOR):
            conn.putrequest(method, path, skip_accept_encoding=True)
            conn.putheader("User-Agent", USER_AGENT)
            conn.putheader("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            conn.putheader("Accept-Encoding", "identity")
            conn.putheader("Connection", "close")
            conn.endheaders()
            response = conn.getresponse()
            limit = ctx.max_response_bytes
            body = b"" if method == "HEAD" else response.read(limit + 1)
        headers: dict[str, str] = {}
        cookies: list[dict[str, Any]] = []
        for name, value in response.getheaders():
            key = name.lower()
            if key == "set-cookie":
                if len(cookies) < MAX_COOKIES:
                    cookies.append(parse_cookie(value))
                continue
            value = value.strip()
            if key in headers:
                headers[key] = (headers[key] + ", " + value)[:MAX_HEADER_VALUE]
            elif len(headers) < MAX_HEADERS:
                headers[key] = value[:MAX_HEADER_VALUE]
        version = {9: "HTTP/0.9", 10: "HTTP/1.0", 11: "HTTP/1.1"}.get(response.version, "HTTP/?")
        return {
            "status": response.status,
            "reason": response.reason[:80],
            "headers": headers,
            "cookies": cookies,
            "body": body[:limit],
            "truncated": len(body) > limit,
            "location": response.getheader("Location"),
            "version": version,
            "auth": response.headers.get_all("WWW-Authenticate") or [],
        }
    finally:
        conn.close()


def inspect_http(
    endpoint: Endpoint,
    scheme: str,
    port: int,
    path: str = "/",
    timeout: float = 3.0,
    *,
    ctx: ScanContext | None = None,
    follow_redirects: bool = True,
    max_redirects: int = MAX_REDIRECTS,
    verify_tls: bool = True,
    method: str = "GET",
) -> HTTPResult:
    """Inspect one URL on the pinned endpoint, following in-scope redirects.

    Headers, cookies, title, and authentication data describe the FIRST response (the URL that
    was requested). The redirect chain and final status are recorded separately.
    """
    if scheme not in ("http", "https"):
        raise UsageError("scheme must be http or https")
    if not path.startswith("/") or "\r" in path or "\n" in path:
        raise UsageError("Invalid request path")
    if method not in ("GET", "HEAD"):
        raise UsageError("Only GET and HEAD are supported")
    context = ctx or default_context(timeout)
    url = build_url(scheme, endpoint.host, port, path)
    tls_verified: bool | None = None
    try:
        try:
            first = _request_once(
                endpoint, scheme, port, path, context, timeout, verify_tls, method
            )
            tls_verified = True if scheme == "https" and verify_tls else None
        except ssl.SSLCertVerificationError:
            # Certificate problems are reported by the TLS module; still inspect the headers.
            first = _request_once(endpoint, scheme, port, path, context, timeout, False, method)
            tls_verified = False
    except ScanCancelled:
        raise
    except ScopeError as exc:
        return HTTPResult(port=port, scheme=scheme, url=url, error=f"Scope: {exc}")
    except (OSError, ssl.SSLError, http.client.HTTPException, UnicodeError, ValueError) as exc:
        return HTTPResult(
            port=port, scheme=scheme, url=url, error=f"{type(exc).__name__}: {exc}"[:300]
        )

    content_type = first["headers"].get("content-type")
    title = None
    if content_type is None or "html" in content_type.lower():
        title = extract_title(first["body"])
    auth_schemes = sorted(
        {value.split(" ", 1)[0].strip().lower() for value in first["auth"] if value.strip()}
    )
    status = first["status"]
    redirects: list[RedirectHop] = []
    blocked: str | None = None
    final_url, final_status, final_headers = url, status, first["headers"]

    if follow_redirects and 300 <= status < 400 and first["location"]:
        chain = _follow(
            endpoint, scheme, port, url, first, context, timeout, max_redirects, verify_tls
        )
        redirects, blocked, final_url, final_status, final_headers = chain

    return HTTPResult(
        port=port,
        scheme=scheme,
        status=status,
        headers=first["headers"],
        cookies=first["cookies"],
        redirect_present=300 <= status < 400,
        url=url,
        final_url=final_url,
        reason=first["reason"],
        http_version=first["version"],
        title=title,
        content_type=content_type,
        body_bytes=len(first["body"]),
        body_truncated=first["truncated"],
        redirects=redirects,
        redirect_blocked=blocked,
        tls_verified=tls_verified,
        auth_schemes=auth_schemes,
        final_status=final_status,
        final_headers=final_headers if final_url != url else {},
    )


def _follow(
    endpoint: Endpoint,
    scheme: str,
    port: int,
    url: str,
    first: dict[str, Any],
    ctx: ScanContext,
    timeout: float,
    max_redirects: int,
    verify_tls: bool,
) -> tuple[list[RedirectHop], str | None, str, int, dict[str, str]]:
    hops: list[RedirectHop] = []
    current_url, current = url, first
    current_endpoint = endpoint
    for _ in range(max_redirects):
        location = current["location"]
        if not (300 <= current["status"] < 400) or not location:
            break
        target = urljoin(current_url, location.strip())
        parsed = urlsplit(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            hops.append(
                RedirectHop(
                    current_url,
                    current["status"],
                    location[:300],
                    False,
                    "Non-HTTP redirect target not followed",
                )
            )
            return hops, "non-http-location", current_url, current["status"], current["headers"]
        try:
            next_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            hops.append(
                RedirectHop(
                    current_url,
                    current["status"],
                    location[:300],
                    False,
                    "Invalid port in Location",
                )
            )
            return hops, "invalid-location", current_url, current["status"], current["headers"]
        host = parsed.hostname
        if host.lower() == current_endpoint.host:
            next_endpoint = current_endpoint
        elif ctx.scope is None:
            hops.append(
                RedirectHop(
                    current_url,
                    current["status"],
                    location[:300],
                    False,
                    "Cross-host redirect not followed (no scope configured)",
                )
            )
            return hops, "cross-host", current_url, current["status"], current["headers"]
        elif not ctx.scope.networks and not ctx.scope.is_host_allowed(host):
            # Only exact names/IPs are allowlisted: decide without leaking a DNS query.
            hops.append(
                RedirectHop(
                    current_url,
                    current["status"],
                    location[:300],
                    False,
                    f"Out of scope, not followed: {host} is not allowlisted",
                )
            )
            return hops, "out-of-scope", current_url, current["status"], current["headers"]
        else:
            try:
                next_endpoint = ctx.scope.resolve(host)
            except ProbeQuillError as exc:
                hops.append(
                    RedirectHop(
                        current_url,
                        current["status"],
                        location[:300],
                        False,
                        f"Out of scope, not followed: {exc}"[:200],
                    )
                )
                return hops, "out-of-scope", current_url, current["status"], current["headers"]
        hops.append(RedirectHop(current_url, current["status"], location[:300], True))
        path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parsed.query:
            path += "?" + parsed.query  # server-provided; sent only to an in-scope host
        try:
            nxt = _request_once(
                next_endpoint, parsed.scheme, next_port, path, ctx, timeout, verify_tls, "GET"
            )
        except ssl.SSLCertVerificationError:
            nxt = _request_once(
                next_endpoint, parsed.scheme, next_port, path, ctx, timeout, False, "GET"
            )
        except (OSError, ssl.SSLError, http.client.HTTPException, UnicodeError, ValueError) as exc:
            return hops, f"request-failed: {type(exc).__name__}", target, 0, {}
        current_url = build_url(parsed.scheme, next_endpoint.host, next_port, path)
        current_endpoint, current = next_endpoint, nxt
    else:
        if 300 <= current["status"] < 400:
            return hops, "too-many-redirects", current_url, current["status"], current["headers"]
    return hops, None, current_url, current["status"], current["headers"]
