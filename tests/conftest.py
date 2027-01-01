"""Shared loopback-only fixtures. No test contacts anything but 127.0.0.1 / ::1."""

from __future__ import annotations

import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from probequill.lab import Lab, make_self_signed
from probequill.models import Endpoint

LOCAL = Endpoint("127.0.0.1", "127.0.0.1", socket.AF_INET)


def ipv6_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.fixture(autouse=True)
def private_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Default output goes to ``./reports``: keep test runs out of the real audit log."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PROBEQUILL_HOME", str(tmp_path / "home"))


requires_ipv6 = pytest.mark.skipif(not ipv6_available(), reason="IPv6 loopback unavailable")


class TestHandler(BaseHTTPRequestHandler):
    server_version = "Local-Test/1.0"
    sys_version = ""

    def _reply(self) -> None:
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://out-of-scope.invalid/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/hop":
            self.send_response(301)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/big":
            body = b"<html><title>Big</title>" + b"A" * 200_000
        elif self.path == "/json":
            body = b'{"ok": true}'
        else:
            body = b"<html><head><title>Test &amp; Page</title></head><body>hi</body></html>"
        self.send_response(200)
        self.send_header(
            "Content-Type",
            "application/json" if self.path == "/json" else "text/html; charset=utf-8",
        )
        self.send_header("Set-Cookie", "session=SECRET_VALUE; Path=/; SameSite=Lax")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _reply
    do_HEAD = _reply

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def local_http() -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


@pytest.fixture
def tcp_server() -> Iterator[Callable[[Callable[[socket.socket], None]], int]]:
    """Factory: start a loopback TCP server running ``handler(conn)`` per connection."""
    listeners: list[socket.socket] = []

    def start(handler: Callable[[socket.socket], None]) -> int:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listeners.append(listener)

        def loop() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return

                def serve(c: socket.socket = conn) -> None:
                    with c:
                        try:
                            handler(c)
                        except OSError:
                            pass

                threading.Thread(target=serve, daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return int(listener.getsockname()[1])

    yield start
    for listener in listeners:
        listener.close()


def greeting(
    data: bytes, delay: float = 0.0, ehlo: bytes | None = None
) -> Callable[[socket.socket], None]:
    def handler(conn: socket.socket) -> None:
        time.sleep(delay)
        conn.sendall(data)
        conn.settimeout(2)
        try:
            request = conn.recv(1024)
        except OSError:
            return
        if request.startswith(b"EHLO") and ehlo is not None:
            conn.sendall(ehlo)
            try:
                conn.recv(64)
            except OSError:
                pass

    return handler


def reply_to(mapping: dict[bytes, bytes]) -> Callable[[socket.socket], None]:
    """Answer the first request whose prefix matches; stay silent otherwise."""

    def handler(conn: socket.socket) -> None:
        conn.settimeout(3)
        while True:
            try:
                data = conn.recv(1024)
            except OSError:
                return
            if not data:
                return
            for prefix, answer in mapping.items():
                if prefix in data:
                    conn.sendall(answer)
                    break

    return handler


@pytest.fixture
def silent_port(tcp_server: Callable[..., int]) -> int:
    return tcp_server(lambda conn: time.sleep(5))


@pytest.fixture
def blackhole_port() -> Iterator[int]:
    """A loopback port whose accept backlog is full, so further SYNs are dropped by Linux.

    This reproduces a real connect() timeout without leaving the machine.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    port = listener.getsockname()[1]
    fillers = []
    for _ in range(8):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        sock.connect_ex(("127.0.0.1", port))
        fillers.append(sock)
    time.sleep(0.2)
    probe = socket.socket()
    # Windows refuses instead of dropping, but takes about 2 s to say so.
    probe.settimeout(4 if sys.platform == "win32" else 0.3)
    try:
        probe.connect(("127.0.0.1", port))
        timed_out = False
    except TimeoutError:
        timed_out = True
    except OSError:
        timed_out = False
    finally:
        probe.close()
    if not timed_out:
        pytest.skip("Platform does not drop SYNs on a full backlog")
    yield port
    for sock in fillers:
        sock.close()
    listener.close()


@pytest.fixture
def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _free_block(size: int) -> int:
    for base in range(20_000, 60_000, 97):
        sockets = []
        try:
            for offset in range(size):
                tcp = socket.socket()
                tcp.bind(("127.0.0.1", base + offset))
                sockets.append(tcp)
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp.bind(("127.0.0.1", base + offset))
                sockets.append(udp)
            return base
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("No free port block")


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    instance = Lab(_free_block(7)).start()
    time.sleep(0.2)
    try:
        yield instance
    finally:
        instance.stop()


@pytest.fixture
def tls_server(tmp_path: Path) -> Callable[..., int]:
    """Factory for a loopback TLS server with a chosen certificate."""

    def start(
        cert: Path,
        key: Path,
        *,
        minimum: ssl.TLSVersion | None = None,
        seclevel0: bool = False,
        http: bool = True,
    ) -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if seclevel0:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.load_cert_chain(cert, key)
        if minimum is not None:
            context.minimum_version = minimum
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)

        def loop() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return

                def serve(c: socket.socket = conn) -> None:
                    try:
                        with context.wrap_socket(c, server_side=True) as tls:
                            tls.settimeout(2)
                            if http:
                                tls.recv(2048)
                                tls.sendall(
                                    b"HTTP/1.1 200 OK\r\nServer: TLS-Test\r\n"
                                    b"Content-Type: text/html\r\nContent-Length: 5\r\n"
                                    b"Connection: close\r\n\r\nhello"
                                )
                    except (ssl.SSLError, OSError):
                        pass
                    finally:
                        c.close()

                threading.Thread(target=serve, daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return int(listener.getsockname()[1])

    return start


@pytest.fixture
def self_signed(tmp_path: Path) -> tuple[Path, Path]:
    return make_self_signed(tmp_path, "localhost", san_dns=["localhost"], san_ips=["127.0.0.1"])
