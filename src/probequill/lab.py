"""A self-contained local lab: deliberately misconfigured *emulator* services on loopback.

Purpose: reproducible demos, end-to-end tests, and Nmap comparisons without touching any real
system. Every service binds to 127.0.0.1 only and identifies itself as a ProbeQuill lab emulator
where the protocol allows (HTTP Server header, SSH comment, TLS certificate subject).

Port layout (base port B, default 18080):

====  =====================================================================================
B+0   HTTP "intranet" page: no security headers, cookie without flags, /admin -> Basic auth
B+1   HTTP that redirects to the HTTPS service on B+2
B+2   HTTPS with a self-signed certificate for "lab.probequill.test" (hostname mismatch when
      reached as 127.0.0.1), HSTS missing, cookie without Secure
B+3   HTTP redirect to https://example.com/ (outside any lab scope; must not be followed)
B+4   SSH banner emulator (sends a version string, then closes)
B+5   Redis protocol emulator answering PING/INFO without authentication
B+6   UDP DNS emulator (answers any query with REFUSED, matching the query id)
====  =====================================================================================

The SSH and Redis emulators implement just enough protocol to be identified. They are not real
servers and store nothing.
"""

from __future__ import annotations

import socket
import ssl
import struct
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

LAB_HOST = "127.0.0.1"
SERVER_HEADER = "ProbeQuill-Lab/1.0"
PAGE = (
    b"<!doctype html><html><head><title>Lab Intranet Portal</title></head>"
    b"<body><h1>Lab Intranet Portal</h1><p>Local ProbeQuill lab emulator.</p></body></html>"
)


def _handler(kind: str, https_port: int) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = SERVER_HEADER
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, headers: dict[str, str], body: bytes) -> None:
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:
            if kind == "redirect-https":
                self._send(301, {"Location": f"https://127.0.0.1:{https_port}{self.path}"}, b"")
            elif kind == "redirect-out":
                self._send(302, {"Location": "https://example.com/"}, b"")
            elif self.path.startswith("/admin"):
                self._send(
                    401,
                    {"WWW-Authenticate": 'Basic realm="lab-admin"', "Content-Type": "text/plain"},
                    b"auth required",
                )
            elif self.path == "/api":
                self._send(200, {"Content-Type": "application/json"}, b'{"ok": true}')
            else:
                cookie = "lab_session=emulated-not-a-secret; Path=/"
                if kind == "https":
                    cookie += "; HttpOnly; SameSite=Lax"
                self._send(
                    200,
                    {
                        "Content-Type": "text/html; charset=utf-8",
                        "Set-Cookie": cookie,
                        "X-Powered-By": "LabFramework/2.1",
                    },
                    PAGE,
                )

        do_HEAD = do_GET

    return Handler


def make_self_signed(
    directory: Path,
    common_name: str = "lab.probequill.test",
    days: int = 30,
    san_dns: list[str] | None = None,
    san_ips: list[str] | None = None,
    key_size: int = 2048,
    expired: bool = False,
) -> tuple[Path, Path]:
    """Create a throwaway self-signed certificate + key (PEM) for the lab and tests."""
    from ipaddress import ip_address

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ProbeQuill Lab Emulator"),
        ]
    )
    now = datetime.now(UTC)
    start, end = (
        (now - timedelta(days=60), now - timedelta(days=1))
        if expired
        else (now - timedelta(days=1), now + timedelta(days=days))
    )
    alt: list[x509.GeneralName] = [x509.DNSName(d) for d in (san_dns or [common_name])]
    alt += [x509.IPAddress(ip_address(i)) for i in (san_ips or [])]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path, cert_path = directory / "lab-key.pem", directory / "lab-cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _ssh_emulator(conn: socket.socket) -> None:
    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 ProbeQuill-Lab-Emulator\r\n")
    time.sleep(0.3)


def _redis_emulator(conn: socket.socket) -> None:
    conn.settimeout(5)
    while True:
        try:
            data = conn.recv(1024)
        except OSError:
            return
        if not data:
            return
        upper = data.upper()
        if b"PING" in upper:
            conn.sendall(b"+PONG\r\n")
        elif b"INFO" in upper:
            body = b"# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"
            conn.sendall(b"$%d\r\n%s\r\n" % (len(body), body))
        else:
            conn.sendall(b"-ERR unknown command (ProbeQuill lab emulator)\r\n")


@dataclass
class Lab:
    base_port: int = 18080
    servers: list[Any] = field(default_factory=list)
    threads: list[threading.Thread] = field(default_factory=list)
    sockets: list[socket.socket] = field(default_factory=list)
    _tmp: tempfile.TemporaryDirectory[str] | None = None
    _stop: threading.Event = field(default_factory=threading.Event)

    @property
    def ports(self) -> dict[str, int]:
        b = self.base_port
        return {
            "http": b,
            "http_redirect_https": b + 1,
            "https": b + 2,
            "http_redirect_out_of_scope": b + 3,
            "ssh_emulator": b + 4,
            "redis_emulator": b + 5,
            "dns_udp_emulator": b + 6,
        }

    def _http(self, port: int, kind: str, context: ssl.SSLContext | None = None) -> None:
        server = ThreadingHTTPServer((LAB_HOST, port), _handler(kind, self.base_port + 2))
        server.daemon_threads = True
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append(server)
        self.threads.append(thread)

    def _tcp(self, port: int, handler: Any) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LAB_HOST, port))
        listener.listen(32)
        listener.settimeout(0.5)
        self.sockets.append(listener)

        def loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return

                def serve(c: socket.socket = conn) -> None:
                    with c:
                        try:
                            handler(c)
                        except OSError:
                            pass

                threading.Thread(target=serve, daemon=True).start()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.threads.append(thread)

    def _dns_udp(self, port: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((LAB_HOST, port))
        sock.settimeout(0.5)
        self.sockets.append(sock)

        def loop() -> None:
            while not self._stop.is_set():
                try:
                    data, peer = sock.recvfrom(512)
                except TimeoutError:
                    continue
                except OSError:
                    return
                if len(data) >= 12:
                    query_id = struct.unpack(">H", data[:2])[0]
                    reply = struct.pack(">HHHHHH", query_id, 0x8185, 1, 0, 0, 0) + data[12:]
                    sock.sendto(reply, peer)

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.threads.append(thread)

    def start(self) -> Lab:
        self._tmp = tempfile.TemporaryDirectory(prefix="probequill-lab-")
        cert, key = make_self_signed(Path(self._tmp.name))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        p = self.ports
        try:
            self._http(p["http"], "app")
            self._http(p["http_redirect_https"], "redirect-https")
            self._http(p["https"], "https", context)
            self._http(p["http_redirect_out_of_scope"], "redirect-out")
            self._tcp(p["ssh_emulator"], _ssh_emulator)
            self._tcp(p["redis_emulator"], _redis_emulator)
            self._dns_udp(p["dns_udp_emulator"])
        except OSError:
            self.stop()
            raise
        return self

    def stop(self) -> None:
        self._stop.set()
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for sock in self.sockets:
            sock.close()
        if self._tmp is not None:
            self._tmp.cleanup()

    def __enter__(self) -> Lab:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
