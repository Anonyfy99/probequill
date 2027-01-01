"""Fingerprinting tests with realistic protocol bytes and live loopback servers."""

from __future__ import annotations

import struct

import pytest

from probequill.fingerprint import fingerprint_service, match_greeting, parse_banner
from probequill.services import identify_banner, inspect_service
from tests.conftest import LOCAL, greeting, reply_to


def mysql_handshake(version: bytes) -> bytes:
    body = b"\x0a" + version + b"\x00" + b"\x08\x00\x00\x00" + b"abcdefgh\x00" + b"\xff\xf7"
    return len(body).to_bytes(3, "little") + b"\x00" + body


@pytest.mark.parametrize(
    ("data", "service", "product", "version"),
    [
        (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n", "ssh", "OpenSSH", "9.6p1"),
        (b"SSH-2.0-dropbear_2022.83\r\n", "ssh", "dropbear", "2022.83"),
        (b"SSH-1.99-Cisco-1.25\r\n", "ssh", "Cisco", "1.25"),
        (b"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsftpd", "3.0.5"),
        (b"220 ProFTPD 1.3.8 Server (Debian) [::ffff:10.0.0.5]\r\n", "ftp", "ProFTPD", "1.3.8"),
        (b"220 mail.example.com ESMTP Exim 4.96 Tue, 24 Nov 2026\r\n", "smtp", "Exim", "4.96"),
        (b"220 mx.example.com ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix", None),
        (b"+OK Dovecot (Ubuntu) ready.\r\n", "pop3", "Dovecot", None),
        (b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n", "imap", "Dovecot", None),
        (mysql_handshake(b"8.0.36-0ubuntu0.22.04.1"), "mysql", "MySQL", "8.0.36"),
        (mysql_handshake(b"5.5.5-10.11.6-MariaDB-0+deb12u1"), "mysql", "MariaDB", "10.11.6"),
        (b"RFB 003.008\n", "vnc", None, None),
        (b"\xff\xfd\x18\xff\xfd\x20", "telnet", None, None),
    ],
)
def test_greeting_signatures(data, service, product, version):
    found = match_greeting(data)
    assert found is not None
    assert (found.service, found.product, found.version) == (service, product, version)


def test_mysql_host_not_allowed_error_packet():
    message = b"Host '10.0.0.9' is not allowed to connect to this MySQL server"
    body = b"\xff" + (1130).to_bytes(2, "little") + message
    found = match_greeting(len(body).to_bytes(3, "little") + b"\x00" + body)
    assert found and found.service == "mysql" and found.version is None


@pytest.mark.parametrize(
    ("data", "service", "product", "version"),
    [
        (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n", "http", "nginx", "1.24.0"),
        (
            b"HTTP/1.1 403 Forbidden\r\nServer: Apache/2.4.58 (Ubuntu)\r\n\r\n",
            "http",
            "Apache",
            "2.4.58",
        ),
        (b"HTTP/1.0 200 OK\r\nServer: cloudflare\r\n\r\n", "http", "cloudflare", None),
        (b"HTTP/1.1 404 Not Found\r\n\r\n", "http", None, None),
        (b"VERSION 1.6.21\r\n", "memcached", "memcached", "1.6.21"),
    ],
)
def test_response_signatures(data, service, product, version):
    result = parse_banner(1234, data)
    assert (result.service, result.product, result.version) == (service, product, version)
    assert result.confidence == "high"


def test_no_port_number_guessing_and_no_fabricated_versions():
    for port in (22, 80, 8080, 3306):
        result = parse_banner(port, b"hello world")
        assert result.service == "unknown" and result.version is None
    assert identify_banner(b"hello world")[0] == "unknown"
    assert identify_banner(b"SSH-2.0-OpenSSH_9.0\r\n")[0] == "ssh"


def test_http_on_nonstandard_port_identified_from_response(local_http):
    result = fingerprint_service(LOCAL, local_http, timeout=1.0, greeting_timeout=0.3)
    assert result.service == "http" and result.confidence == "high"
    assert result.product == "Local-Test" and result.version == "1.0"
    assert result.method == "probe:http"


def test_port_8080_style_service_not_called_http(tcp_server):
    """A non-HTTP service must not be labelled HTTP, whatever its port number."""
    port = tcp_server(reply_to({b"*1\r\n$4\r\nPING": b"-NOAUTH Authentication required.\r\n"}))
    result = fingerprint_service(LOCAL, port, timeout=0.5, greeting_timeout=0.2)
    assert result.service == "redis" and result.extra["auth_required"] is True


def test_redis_without_auth_reports_version(tcp_server):
    info = b"# Server\r\nredis_version:7.2.4\r\n"
    port = tcp_server(
        reply_to({b"PING": b"+PONG\r\n", b"INFO": b"$%d\r\n%s\r\n" % (len(info), info)})
    )
    result = fingerprint_service(LOCAL, port, timeout=0.5, greeting_timeout=0.2)
    assert (result.service, result.product, result.version) == ("redis", "Redis", "7.2.4")
    assert result.extra["auth_required"] is False


def test_postgresql_sslrequest(tcp_server):
    port = tcp_server(reply_to({struct.pack(">II", 8, 80877103): b"N"}))
    result = fingerprint_service(LOCAL, port, timeout=0.5, greeting_timeout=0.2)
    assert result.service == "postgresql" and result.version is None


def test_slow_greeting_is_still_captured(tcp_server):
    port = tcp_server(
        greeting(
            b"220 mx.test ESMTP Postfix\r\n", delay=0.9, ehlo=b"250-mx.test\r\n250 STARTTLS\r\n"
        )
    )
    result = inspect_service(LOCAL, port, timeout=1.0)
    assert result.service == "smtp" and result.extra["starttls_advertised"] is True


def test_bare_220_is_disambiguated_by_ehlo(tcp_server):
    smtp = tcp_server(greeting(b"220 welcome\r\n", ehlo=b"250-host\r\n250 SIZE 1000\r\n"))
    assert fingerprint_service(LOCAL, smtp, timeout=1.0).service == "smtp"
    ftp = tcp_server(greeting(b"220 welcome\r\n", ehlo=b"500 Unknown command.\r\n"))
    result = fingerprint_service(LOCAL, ftp, timeout=1.0)
    assert result.service == "ftp" and result.confidence == "medium"


def test_unrecognized_greeting_keeps_banner(tcp_server):
    port = tcp_server(greeting(b"WELCOME TO THE MACHINE v1\r\n"))
    result = fingerprint_service(LOCAL, port, timeout=0.5)
    assert result.service == "unknown" and "WELCOME" in (result.banner or "")


def test_silent_service_is_unknown(silent_port):
    result = fingerprint_service(LOCAL, silent_port, timeout=0.2, greeting_timeout=0.2)
    assert result.service == "unknown" and result.confidence == "low"


def test_tls_wrapped_http_identified_as_https(tls_server, self_signed):
    cert, key = self_signed
    port = tls_server(cert, key)
    result = fingerprint_service(LOCAL, port, timeout=1.0, greeting_timeout=0.2)
    assert result.service == "https" and result.tls is True
    assert result.product == "TLS-Test"


def test_closed_port_reports_connect_failure(closed_port):
    result = fingerprint_service(LOCAL, closed_port, timeout=0.5)
    assert result.service == "unknown" and result.method == "connect"
