"""Evidence-based service fingerprinting with an extensible signature registry.

How identification works (per open TCP port):

1. **Greeting phase.** Connect and wait briefly. Server-first protocols (SSH, FTP, SMTP, POP3,
   IMAP, MySQL, VNC, Telnet) announce themselves; their greeting is matched against
   :data:`GREETING_SIGNATURES`.
2. **Probe phase.** If the server stays silent, send a short sequence of harmless,
   read-only probes (HTTP GET, TLS ClientHello, Redis PING, PostgreSQL SSLRequest, Memcached
   ``version``, DNS ``version.bind``). Every reply is matched against
   :data:`RESPONSE_SIGNATURES`.
3. **No guessing.** The port number only decides *which probe goes first*. If no signature
   matches, the service is ``unknown`` — port 8080 is never called HTTP without an HTTP reply.

Product and version fields are copied only from text the server returned. Nothing is inferred
from product names, and no vulnerability claims are made here.

To add a protocol, append a :class:`Signature` (and, for client-first protocols, a
:class:`Probe`). See docs/learning-guide.md#adding-a-fingerprint.
"""

from __future__ import annotations

import re
import socket
import ssl
import struct
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from probequill.dnsutil import build_query, parse_txt_answer
from probequill.errors import ScanCancelled, UsageError
from probequill.models import Endpoint, FingerprintResult, ServiceResult
from probequill.net import ScanContext, default_context, open_tcp, recv_bounded

__all__ = [
    "GREETING_SIGNATURES",
    "PROBES",
    "RESPONSE_SIGNATURES",
    "FingerprintResult",
    "Match",
    "Signature",
    "fingerprint_service",
    "match_greeting",
    "match_response",
    "parse_banner",
]

MAX_READ = 8192
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Match:
    service: str
    confidence: str  # high | medium | low
    evidence: str
    product: str | None = None
    version: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Signature:
    """A named matcher from raw response bytes to a :class:`Match` (or ``None``)."""

    name: str
    matcher: Callable[[bytes], Match | None]


def _text(data: bytes, limit: int = 200) -> str:
    """Printable, single-line rendering of response bytes for evidence fields."""
    line = data[:limit].decode("utf-8", errors="replace")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", ".", line).replace("\r", "\\r").replace("\n", "\\n")


def _first_line(data: bytes, limit: int = 200) -> str:
    return _text(data.split(b"\n", 1)[0].rstrip(b"\r"), limit)


def _search(pattern: str, text: str, flags: int = re.IGNORECASE) -> str | None:
    found = re.search(pattern, text, flags)
    return found.group(1) if found else None


# --------------------------------------------------------------------------------------------
# Greeting signatures (server speaks first)
# --------------------------------------------------------------------------------------------


def _ssh(data: bytes) -> Match | None:
    if not data.startswith(b"SSH-"):
        return None
    line = _first_line(data, 255)
    parts = line.split("-", 2)
    if len(parts) < 3:
        return Match("ssh", "medium", line)
    software = parts[2].split(" ", 1)[0]
    product, version = software, None
    for sep in ("_", "-"):
        if sep in software:
            product, version = software.split(sep, 1)
            break
    return Match(
        "ssh", "high", line, product or None, version or None, {"protocol_version": parts[1]}
    )


_FTP_PRODUCTS = (
    (r"\(vsFTPd ([\d.]+)\)", "vsftpd"),
    (r"ProFTPD ([\d.]+[a-z]?)", "ProFTPD"),
    (r"FileZilla Server(?: version)? ([\d.]+(?: beta)?)", "FileZilla Server"),
    (r"Pure-FTPd", "Pure-FTPd"),
    (r"Microsoft FTP Service", "Microsoft ftpd"),
)
_SMTP_PRODUCTS = (
    (r"Exim ([\d.]+)", "Exim"),
    (r"Sendmail ([\d.]+[^\s;/]*)", "Sendmail"),
    (r"\bPostfix\b", "Postfix"),
    (r"Microsoft ESMTP MAIL Service", "Microsoft Exchange smtpd"),
    (r"OpenSMTPD", "OpenSMTPD"),
)


def _product_from(
    patterns: tuple[tuple[str, str], ...], text: str
) -> tuple[str | None, str | None]:
    for pattern, product in patterns:
        found = re.search(pattern, text, re.IGNORECASE)
        if found:
            return product, (found.group(1) if found.groups() else None)
    return None, None


def _ftp_or_smtp(data: bytes) -> Match | None:
    if not data.startswith(b"220"):
        return None
    line = _first_line(data)
    lower = line.lower()
    if "ftp" in lower or "filezilla" in lower:
        product, version = _product_from(_FTP_PRODUCTS, line)
        return Match("ftp", "high", line, product, version)
    if "smtp" in lower or "mail" in lower or "postfix" in lower or "exim" in lower:
        product, version = _product_from(_SMTP_PRODUCTS, line)
        return Match("smtp", "high", line, product, version)
    # Bare "220" — ambiguous between FTP and SMTP; resolved by an EHLO follow-up.
    return Match("ftp-or-smtp", "low", line)


def _pop3(data: bytes) -> Match | None:
    if not data.startswith(b"+OK"):
        return None
    line = _first_line(data)
    product = "Dovecot" if "dovecot" in line.lower() else None
    return Match("pop3", "high" if "pop" in line.lower() or product else "medium", line, product)


def _imap(data: bytes) -> Match | None:
    if not data.startswith(b"* OK") and not data.startswith(b"* PREAUTH"):
        return None
    line = _first_line(data, 300)
    product = "Dovecot" if "dovecot" in line.lower() else None
    extra = {"starttls_advertised": "STARTTLS" in line.upper()}
    return Match("imap", "high", line, product, None, extra)


def _mysql(data: bytes) -> Match | None:
    # Protocol::Handshake: 3-byte length, sequence id 0, then protocol version 10.
    if len(data) < 6:
        return None
    length = int.from_bytes(data[:3], "little")
    if data[3] != 0 or length < 2 or length > 4096:
        return None
    if data[4] == 0x0A:
        end = data.find(b"\x00", 5)
        if end == -1 or end - 5 > 80:
            return None
        server_version = data[5:end].decode("ascii", errors="replace")
        if not re.match(r"^\d+\.\d+", server_version):
            return None
        product = "MariaDB" if "mariadb" in server_version.lower() else "MySQL"
        version = server_version.split("-", 1)[0]
        if product == "MariaDB":
            version = _search(r"(\d+\.\d+\.\d+)-MariaDB", server_version) or version
        return Match(
            "mysql",
            "high",
            f"MySQL protocol 10 handshake, server version {server_version!r}",
            product,
            version,
        )
    if data[4] == 0xFF and len(data) > 7:
        code = int.from_bytes(data[5:7], "little")
        message = data[7:].lstrip(b"#").decode("utf-8", errors="replace")
        if "mysql" in message.lower() or "mariadb" in message.lower() or code in (1129, 1130):
            return Match(
                "mysql",
                "high",
                f"MySQL error packet {code}: {message[:120]}",
                extra={"error_code": code},
            )
    return None


def _vnc(data: bytes) -> Match | None:
    found = re.match(rb"RFB (\d{3})\.(\d{3})\n", data)
    if not found:
        return None
    protocol = f"{int(found.group(1))}.{int(found.group(2))}"
    return Match("vnc", "high", _first_line(data), extra={"rfb_protocol": protocol})


def _telnet(data: bytes) -> Match | None:
    if len(data) >= 3 and data[0] == 0xFF and data[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return Match("telnet", "high", f"Telnet IAC negotiation bytes {data[:9].hex()}")
    return None


GREETING_SIGNATURES: list[Signature] = [
    Signature("ssh", _ssh),
    Signature("ftp-smtp", _ftp_or_smtp),
    Signature("pop3", _pop3),
    Signature("imap", _imap),
    Signature("mysql", _mysql),
    Signature("vnc", _vnc),
    Signature("telnet", _telnet),
]


# --------------------------------------------------------------------------------------------
# Response signatures (client speaks first)
# --------------------------------------------------------------------------------------------

_STATUS_RE = re.compile(rb"^HTTP/(\d(?:\.\d)?) (\d{3})")
_SERVER_RE = re.compile(rb"(?im)^server:[ \t]*([^\r\n]{1,200})")


def parse_server_header(value: str) -> tuple[str | None, str | None]:
    """'nginx/1.25.3' -> ('nginx', '1.25.3'); 'Apache/2.4.58 (Ubuntu)' -> ('Apache', '2.4.58')."""
    value = value.strip()
    if not value:
        return None, None
    first = value.split(" ", 1)[0]
    if "/" in first:
        product, version = first.split("/", 1)
        version_match = re.match(r"[0-9][0-9A-Za-z.\-_]*", version)
        return product[:60] or None, version_match.group(0)[:40] if version_match else None
    return first[:60], None


def _http(data: bytes) -> Match | None:
    status = _STATUS_RE.match(data)
    if not status:
        return None
    header = _SERVER_RE.search(data)
    server = header.group(1).decode("latin-1", errors="replace").strip() if header else ""
    product, version = parse_server_header(server)
    evidence = _first_line(data, 100) + (f"; Server: {server[:100]}" if server else "")
    return Match(
        "http",
        "high",
        evidence,
        product,
        version,
        {"status": int(status.group(2)), "server_header": server or None},
    )


def _redis(data: bytes) -> Match | None:
    text = _first_line(data)
    if data.startswith(b"+PONG"):
        return Match(
            "redis",
            "high",
            "PING answered +PONG without authentication",
            extra={"auth_required": False},
        )
    if data.startswith(b"-NOAUTH") or data.startswith(b"-WRONGPASS"):
        return Match("redis", "high", text, extra={"auth_required": True})
    if data.startswith(b"-DENIED") and b"protected mode" in data:
        return Match("redis", "high", text[:120], extra={"protected_mode": True})
    if re.match(rb"^-ERR (unknown command|wrong number of arguments)", data):
        return Match("redis", "medium", text)
    return None


def _memcached(data: bytes) -> Match | None:
    found = re.match(rb"^VERSION ([0-9][0-9A-Za-z.\-]*)\r\n", data)
    if found:
        return Match(
            "memcached", "high", _first_line(data), "memcached", found.group(1).decode("ascii")
        )
    return None


def _postgresql(data: bytes) -> Match | None:
    # A reply to SSLRequest is exactly one byte: 'S' (TLS available) or 'N' (no TLS).
    if data in (b"S", b"N"):
        return Match(
            "postgresql",
            "medium",
            f"SSLRequest answered {data.decode()!r} (single-byte PostgreSQL reply)",
            extra={"tls_supported": data == b"S"},
        )
    # ErrorResponse: 'E', int32 length, then fields like 'SFATAL'.
    if data[:1] == b"E" and len(data) > 6 and (b"SFATAL" in data or b"SERROR" in data):
        return Match("postgresql", "high", f"PostgreSQL ErrorResponse: {_text(data[5:], 120)}")
    return None


RESPONSE_SIGNATURES: list[Signature] = [
    Signature("http", _http),
    Signature("redis", _redis),
    Signature("memcached", _memcached),
    *GREETING_SIGNATURES,
]


def match_greeting(data: bytes) -> Match | None:
    for signature in GREETING_SIGNATURES:
        found = signature.matcher(data)
        if found:
            return found
    return None


def match_response(data: bytes) -> Match | None:
    for signature in RESPONSE_SIGNATURES:
        found = signature.matcher(data)
        if found:
            return found
    return None


# --------------------------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Probe:
    """A harmless client-first probe and the matcher used to interpret its reply."""

    name: str
    hint_ports: frozenset[int]
    run: Callable[[socket.socket, Endpoint, int, float], Match | None]


def _host_header(endpoint: Endpoint, port: int, default_port: int) -> str:
    host = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
    return host if port == default_port else f"{host}:{port}"


def _http_request(endpoint: Endpoint, port: int, default_port: int) -> bytes:
    return (
        f"GET / HTTP/1.0\r\nHost: {_host_header(endpoint, port, default_port)}\r\n"
        "User-Agent: ProbeQuill/1.0 (authorized-assessment)\r\nAccept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")


def _run_http(sock: socket.socket, endpoint: Endpoint, port: int, timeout: float) -> Match | None:
    sock.sendall(_http_request(endpoint, port, 80))
    return match_response(recv_bounded(sock, MAX_READ, timeout, stop_after=b"\r\n\r\n"))


def _run_redis(sock: socket.socket, endpoint: Endpoint, port: int, timeout: float) -> Match | None:
    sock.sendall(b"*1\r\n$4\r\nPING\r\n")
    data = recv_bounded(sock, 512, timeout, stop_after=b"\r\n")
    found = match_response(data)
    if found and found.service == "redis" and found.extra.get("auth_required") is False:
        # Read-only INFO to obtain the self-reported version. No keys are read or written.
        sock.sendall(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")
        info = recv_bounded(sock, MAX_READ, timeout, stop_after=b"\r\n\r\n").decode(
            "utf-8", errors="replace"
        )
        version = _search(r"redis_version:([0-9][0-9A-Za-z.\-]*)", info)
        if version:
            found = replace(
                found,
                product="Redis",
                version=version,
                evidence=found.evidence + f"; INFO server reports redis_version:{version}",
            )
    return found


def _run_memcached(
    sock: socket.socket, endpoint: Endpoint, port: int, timeout: float
) -> Match | None:
    sock.sendall(b"version\r\n")
    return match_response(recv_bounded(sock, 256, timeout, stop_after=b"\r\n"))


def _run_postgresql(
    sock: socket.socket, endpoint: Endpoint, port: int, timeout: float
) -> Match | None:
    sock.sendall(struct.pack(">II", 8, 80877103))  # SSLRequest
    data = recv_bounded(sock, 512, timeout)
    return _postgresql(data) or match_response(data)


def _run_dns(sock: socket.socket, endpoint: Endpoint, port: int, timeout: float) -> Match | None:
    query_id, packet = build_query("version.bind", qtype=16, qclass=3)  # TXT, CHAOS
    sock.sendall(struct.pack(">H", len(packet)) + packet)
    data = recv_bounded(sock, 4096, timeout)
    if len(data) < 14:
        return match_response(data) if data else None
    body = data[2:]
    rid, flags = struct.unpack(">HH", body[:4])
    if rid != query_id or not flags & 0x8000:
        return match_response(data)
    version = parse_txt_answer(body)
    evidence = "DNS-over-TCP response with matching query id"
    if version:
        evidence += f"; version.bind TXT {version!r}"
    return Match("dns", "high", evidence, None, None, {"version_bind": version})


def _run_tls(sock: socket.socket, endpoint: Endpoint, port: int, timeout: float) -> Match | None:
    """Complete a TLS handshake (no certificate trust decision here), then look inside."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # identification only; tls.py performs validation
    try:
        tls_sock = context.wrap_socket(
            sock, server_hostname=endpoint.host, do_handshake_on_connect=False
        )
        tls_sock.settimeout(timeout)
        tls_sock.do_handshake()
    except (ssl.SSLError, OSError):
        return None
    version = tls_sock.version()
    inner = recv_bounded(tls_sock, 1024, min(timeout, 1.0))
    found = match_greeting(inner) if inner else None
    if found is None:
        try:
            tls_sock.sendall(_http_request(endpoint, port, 443))
            found = match_response(
                recv_bounded(tls_sock, MAX_READ, timeout, stop_after=b"\r\n\r\n")
            )
        except OSError:
            found = None
    extra = {"tls": True, "tls_version": version}
    if found is None:
        return Match(
            "tls",
            "high",
            f"TLS handshake completed ({version}); inner protocol not identified",
            extra=extra,
        )
    service = "https" if found.service == "http" else found.service
    return replace(
        found,
        service=service,
        evidence=f"TLS ({version}) -> {found.evidence}",
        extra={**found.extra, **extra},
    )


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in value else socket.AF_INET, value)
    except OSError:
        return False
    return True


PROBES: list[Probe] = [
    Probe(
        "http",
        frozenset({80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200}),
        _run_http,
    ),
    Probe("tls", frozenset({443, 465, 636, 853, 993, 995, 4443, 5986, 6443, 8443, 9443}), _run_tls),
    Probe("redis", frozenset({6379, 6380}), _run_redis),
    Probe("postgresql", frozenset({5432, 5433}), _run_postgresql),
    Probe("memcached", frozenset({11211}), _run_memcached),
    Probe("dns-tcp", frozenset({53}), _run_dns),
]


_CONFIRMING_PROBE: dict[str, Probe] = {
    "redis": PROBES[2],
    "postgresql": PROBES[3],
    "memcached": PROBES[4],
}


def _run_single(
    probe: Probe, endpoint: Endpoint, port: int, timeout: float, context: ScanContext
) -> Match | None:
    try:
        context.count("service_probes")
        with open_tcp(endpoint, port, context, timeout) as conn:
            return probe.run(conn, endpoint, port, timeout)
    except (OSError, TimeoutError, ssl.SSLError):
        return None


def probe_order(port: int) -> list[Probe]:
    """Probes whose hint matches ``port`` go first; order is otherwise fixed."""
    hinted = [p for p in PROBES if port in p.hint_ports]
    return hinted + [p for p in PROBES if p not in hinted]


# --------------------------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------------------------


def _to_result(port: int, found: Match, method: str, banner: bytes | None = None) -> ServiceResult:
    extra = dict(found.extra)
    tls = bool(extra.pop("tls", False))
    return ServiceResult(
        port=port,
        service=found.service,
        product=found.product,
        version=found.version,
        confidence=found.confidence,
        method=method,
        evidence=found.evidence[:300],
        tls=tls,
        banner=_text(banner, 200) if banner else None,
        extra=extra,
    )


def _read_greeting(sock: socket.socket, timeout: float) -> bytes:
    data = recv_bounded(sock, 1024, timeout, stop_after=b"\n")
    if data and b"\n" not in data:
        data += recv_bounded(sock, 1024, 0.2)  # binary greetings (MySQL) lack a newline
    return data


def _smtp_followup(sock: socket.socket, found: Match, timeout: float) -> Match:
    """Send EHLO (and QUIT). Resolves bare-220 ambiguity and records STARTTLS support."""
    try:
        sock.sendall(b"EHLO probequill.invalid\r\n")
        reply = recv_bounded(sock, 2048, timeout, stop_after=b"250 ")
        sock.sendall(b"QUIT\r\n")
    except OSError:
        return found
    text = reply.decode("utf-8", errors="replace")
    if reply.startswith(b"250"):
        extensions = [
            line[4:].split(" ", 1)[0].upper()
            for line in text.splitlines()[1:]
            if line.startswith("250")
        ]
        extra = {
            **found.extra,
            "esmtp_extensions": extensions[:30],
            "starttls_advertised": "STARTTLS" in extensions,
        }
        return replace(
            found,
            service="smtp",
            confidence="high",
            extra=extra,
            evidence=found.evidence + "; EHLO answered 250",
        )
    if found.service == "ftp-or-smtp" and re.match(r"^5\d\d", text):
        return replace(
            found,
            service="ftp",
            confidence="medium",
            evidence=found.evidence + f"; EHLO rejected ({_first_line(reply, 60)})",
        )
    return found


def fingerprint_service(
    endpoint: Endpoint,
    port: int,
    *,
    timeout: float = 1.0,
    ctx: ScanContext | None = None,
    greeting_timeout: float | None = None,
    max_probes: int = 6,
) -> ServiceResult:
    """Identify the service on an open TCP port from observed protocol behavior."""
    if not 1 <= port <= 65535 or not 0 < timeout <= 30:
        raise UsageError("Invalid port or timeout")
    context = ctx or default_context(timeout)
    wait_greeting = greeting_timeout if greeting_timeout is not None else max(timeout, 1.5)
    banner = b""
    try:
        context.count("service_probes")
        sock = open_tcp(endpoint, port, context, timeout)
    except (OSError, TimeoutError) as exc:
        return ServiceResult(
            port,
            "unknown",
            confidence="low",
            method="connect",
            evidence=f"Could not connect for identification: {type(exc).__name__}",
        )
    reusable: socket.socket | None = None
    try:
        banner = _read_greeting(sock, wait_greeting)
        if banner:
            found = match_greeting(banner)
            if found and found.service in ("smtp", "ftp-or-smtp"):
                found = _smtp_followup(sock, found, timeout)
            if found:
                return _to_result(port, found, "greeting", banner)
            return ServiceResult(
                port,
                "unknown",
                confidence="low",
                method="greeting",
                evidence="Unrecognized greeting",
                banner=_text(banner, 200),
            )
        reusable = sock  # silent server: reuse this connection for the first probe
    except OSError:
        pass
    finally:
        if reusable is None:
            sock.close()

    unrecognized: bytes | None = None
    try:
        for index, probe in enumerate(probe_order(port)[:max_probes]):
            if context.cancel.is_set():
                raise ScanCancelled("Scan cancelled")
            try:
                if index == 0 and reusable is not None:
                    conn = reusable
                else:
                    context.count("service_probes")
                    conn = open_tcp(endpoint, port, context, timeout)
                with conn:
                    found = probe.run(conn, endpoint, port, timeout)
            except ScanCancelled:
                raise
            except (OSError, TimeoutError, ssl.SSLError):
                continue
            if found and found.confidence == "high":
                return _to_result(port, found, f"probe:{probe.name}")
            if found and found.confidence == "medium":
                confirmer = _CONFIRMING_PROBE.get(found.service)
                if confirmer is not None and confirmer is not probe:
                    confirmed = _run_single(confirmer, endpoint, port, timeout, context)
                    if confirmed and confirmed.service == found.service:
                        return _to_result(port, confirmed, f"probe:{confirmer.name}")
                return _to_result(port, found, f"probe:{probe.name}")
            if found and unrecognized is None:
                unrecognized = found.evidence.encode()
    finally:
        if reusable is not None:
            reusable.close()
    return ServiceResult(
        port,
        "unknown",
        confidence="low",
        method="probes",
        evidence="No greeting and no probe reply matched a known signature",
        banner=_text(unrecognized, 200) if unrecognized else None,
    )


def parse_banner(port: int, data: bytes, method: str = "greeting") -> ServiceResult:
    """Classify captured bytes offline (useful for tests and imported banners).

    Never falls back to a port-number guess.
    """
    found = match_response(data[:MAX_READ])
    if found:
        return _to_result(port, found, method, data)
    return ServiceResult(
        port,
        "unknown",
        confidence="low",
        method=method,
        evidence="No supported fingerprint matched",
        banner=_text(data, 200) if data else None,
    )


def best_of(results: list[ServiceResult]) -> ServiceResult:
    return min(
        results, key=lambda r: (r.service == "unknown", _CONFIDENCE_ORDER.get(r.confidence, 3))
    )
