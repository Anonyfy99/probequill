"""An in-process virtual network that the real scanner can assess.

Isolation is structural rather than configured:

* A "connection" is one end of ``socket.socketpair()``; the other end goes to a service thread in
  this process. No port is opened, so nothing else on the machine or network can connect.
* :class:`LabNetwork` implements ``probequill.net.Transport``. When it is installed, the
  connection layer never calls ``connect()``. Unknown addresses fail; there is no fallback.
* Lab hosts live in 192.0.2.0/24, which RFC 5737 reserves for documentation. Even a bug that
  leaked a packet would send it to an address the Internet does not route.
* Lab names resolve through :meth:`LabNetwork.resolver`, never through a DNS server.

The services emulate just enough protocol to be identified and assessed. They are not the real
products. Silent hosts answer "timeout" after a shortened wait so that sweeps stay quick.
"""

from __future__ import annotations

import errno
import ipaddress
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from probequill.config import ScanOptions
from probequill.engine import Progress, run_assessment
from probequill.errors import ScopeError
from probequill.lab import make_self_signed
from probequill.models import Assessment
from probequill.net import ScanContext
from probequill.scope import Scope
from probequill.targets import expand_targets

LAB_NETWORK = "192.0.2.0/24"
LAB_DOMAIN = "corp.example"
DNS_ADDRESS = "192.0.2.53"
SILENT_WAIT = 0.12
_SUBNET = ipaddress.ip_network(LAB_NETWORK)

Handler = Callable[[socket.socket], None]


@dataclass(frozen=True)
class Fix:
    """A remediation the learner can apply, then verify with a rescan."""

    fix_id: str
    address: str
    title: str
    effect: str


@dataclass
class LabHost:
    address: str
    name: str
    system: str
    role: str
    tcp: dict[int, Handler] = field(default_factory=dict)
    udp: dict[int, Handler] = field(default_factory=dict)
    filtered: bool = False  # unlisted ports stay silent instead of answering RST


FIXES: tuple[Fix, ...] = (
    Fix("router-telnet", "192.0.2.1", "Disable Telnet on the router", "Port 23 closes."),
    Fix("router-https", "192.0.2.1", "Move router admin page off plaintext HTTP", "Port 80 closes."),
    Fix("web-cert", "192.0.2.10", "Renew the web certificate", "A certificate valid for 90 days replaces the expired one."),
    Fix("web-headers", "192.0.2.10", "Redirect HTTP to HTTPS and harden responses", "Adds the redirect, security headers and cookie attributes."),
    Fix("redis-auth", "192.0.2.20", "Require a password on Redis", "Unauthenticated commands are refused."),
    Fix("memcached-bind", "192.0.2.20", "Bind Memcached to localhost", "Port 11211 closes."),
    Fix("ftp-off", "192.0.2.30", "Replace FTP with SFTP", "Port 21 closes and port 22 opens."),
    Fix("smtp-tls", "192.0.2.30", "Enable STARTTLS on the mail relay", "The EHLO reply advertises STARTTLS."),
)  # fmt: skip


# -- protocol emulators ------------------------------------------------------------------------


def _banner(data: bytes) -> Handler:
    def serve(conn: socket.socket) -> None:
        conn.sendall(data)
        conn.recv(256)

    return serve


def _silent(conn: socket.socket) -> None:
    conn.recv(4096)
    time.sleep(0.05)


def _dialog(greeting: bytes, answer: Callable[[bytes], bytes | None]) -> Handler:
    """Serve ``greeting`` and then one reply per request until ``answer`` returns None."""

    def serve(conn: socket.socket) -> None:
        if greeting:
            conn.sendall(greeting)
        while data := conn.recv(4096):
            reply = answer(data)
            if reply is None:
                return
            conn.sendall(reply)

    return serve


def _redis(protected: bool) -> Handler:
    info = b"# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"

    def answer(data: bytes) -> bytes | None:
        upper = data.upper()
        if not upper.startswith(b"*"):
            return None
        if protected:
            return b"-NOAUTH Authentication required.\r\n"
        if b"PING" in upper:
            return b"+PONG\r\n"
        if b"INFO" in upper:
            return b"$%d\r\n%s\r\n" % (len(info), info)
        return b"-ERR unknown command\r\n"

    return _dialog(b"", answer)


def _memcached(data: bytes) -> bytes | None:
    return b"VERSION 1.6.21\r\n" if data.startswith(b"version") else None


def _postgres(data: bytes) -> bytes | None:
    return b"N" if data[4:8] == struct.pack(">I", 80877103) else None


def _smtp(starttls: bool) -> Handler:
    def answer(data: bytes) -> bytes | None:
        if data.upper().startswith(b"EHLO"):
            extra = b"250-STARTTLS\r\n" if starttls else b""
            return b"250-files01.corp.example\r\n250-SIZE 10240000\r\n" + extra + b"250 HELP\r\n"
        return None

    return _dialog(b"220 files01.corp.example Microsoft ESMTP MAIL Service ready\r\n", answer)


Response = tuple[int, dict[str, str], bytes]
_REASONS = {200: "OK", 301: "Moved Permanently", 401: "Unauthorized", 404: "Not Found"}


def _http(route: Callable[[str], Response]) -> Handler:
    def serve(conn: socket.socket) -> None:
        request = b""
        while b"\r\n\r\n" not in request and len(request) < 16_384:
            chunk = conn.recv(4096)
            if not chunk:
                return
            request += chunk
        parts = request.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            return
        status, headers, body = route(parts[1])
        lines = [f"HTTP/1.1 {status} {_REASONS[status]}"]
        lines += [f"{k}: {v}" for k, v in headers.items()]
        lines += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
        conn.sendall("\r\n".join(lines).encode("latin-1") + (b"" if parts[0] == "HEAD" else body))

    return serve


def _tls(context: ssl.SSLContext, inner: Handler) -> Handler:
    def serve(conn: socket.socket) -> None:
        with context.wrap_socket(conn, server_side=True) as secure:
            inner(secure)

    return serve


def _page(title: str) -> bytes:
    return (
        f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>"
        "<p>Simulated ProbeQuill lab host.</p></body></html>"
    ).encode()


_HARDENED = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def _zone() -> dict[tuple[str, int], list[bytes]]:
    def name(text: str) -> bytes:
        return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"

    zone: dict[tuple[str, int], list[bytes]] = {
        (LAB_DOMAIN, 2): [name(f"ns1.{LAB_DOMAIN}")],
        (LAB_DOMAIN, 15): [struct.pack(">H", 10) + name(f"files01.{LAB_DOMAIN}")],
        (LAB_DOMAIN, 6): [
            name(f"ns1.{LAB_DOMAIN}") + name(f"admin.{LAB_DOMAIN}") + struct.pack(">5I", 2026120101, 7200, 900, 1209600, 300)
        ],
    }  # fmt: skip
    spf = b"v=spf1 ip4:192.0.2.30 +all"
    zone[LAB_DOMAIN, 16] = [bytes([len(spf)]) + spf]
    for host, last in (
        ("edge-rtr", 1),
        ("web01", 10),
        ("db01", 20),
        ("files01", 30),
        ("vault01", 40),
        ("ns1", 53),
    ):
        zone[f"{host}.{LAB_DOMAIN}", 1] = [bytes([192, 0, 2, last])]
    return zone


def _dns_answer(zone: dict[tuple[str, int], list[bytes]], query: bytes) -> bytes:
    if len(query) < 17:
        return b""
    labels, offset = [], 12
    while query[offset]:
        labels.append(query[offset + 1 : offset + 1 + query[offset]].decode("ascii", "replace"))
        offset += 1 + query[offset]
    kind, klass = struct.unpack_from(">HH", query, offset + 1)
    question = query[12 : offset + 5]
    wanted = ".".join(labels).lower()
    if klass == 3 and wanted == "version.bind":
        text = b"9.18.24-lab"
        answers, rcode = [bytes([len(text)]) + text], 0
    else:
        answers = zone.get((wanted, kind), [])
        rcode = (
            0 if any(n == wanted for n, _ in zone) else (3 if wanted.endswith(LAB_DOMAIN) else 5)
        )
    header = query[:2] + struct.pack(">HHHHH", 0x8400 | rcode, 1, len(answers), 0, 0)
    body = b"".join(struct.pack(">HHHIH", 0xC00C, kind, klass, 300, len(a)) + a for a in answers)
    return header + question + body


class LabNetwork:
    """The simulated ``corp.example`` office. Implements ``probequill.net.Transport``."""

    def __init__(self, fixes: set[str] | None = None) -> None:
        self.fixes: set[str] = set(fixes or ())
        self._lock = threading.Lock()
        self._directory = tempfile.TemporaryDirectory(prefix="probequill-lab-")
        self._contexts: dict[str, ssl.SSLContext] = {}
        self.connections = 0
        self.hosts: dict[str, LabHost] = {}
        self._build()

    def apply(self, fixes: set[str]) -> None:
        """Set which remediations are in place. An empty set restores the original network."""
        unknown = fixes - {f.fix_id for f in FIXES}
        if unknown:
            raise ValueError(f"Unknown fixes: {', '.join(sorted(unknown))}")
        with self._lock:
            self.fixes = set(fixes)
            self._build()

    def _certificate(self, key: str, name: str, address: str, expired: bool) -> ssl.SSLContext:
        if key not in self._contexts:
            directory = Path(self._directory.name) / key
            directory.mkdir()
            cert, private = make_self_signed(
                directory, name, days=90, san_dns=[name], san_ips=[address], expired=expired
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, private)
            self._contexts[key] = context
        return self._contexts[key]

    def _build(self) -> None:
        on = self.fixes.__contains__
        ssh = _banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        router = LabHost("192.0.2.1", "edge-rtr", "Linux appliance", "Internet gateway")
        if not on("router-telnet"):
            router.tcp[23] = _banner(b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\r\nedge-rtr login: ")
        if not on("router-https"):
            router.tcp[80] = _http(
                lambda _p: (401, {"Server": "RouterOS-httpd/3.1", "WWW-Authenticate": 'Basic realm="edge-rtr admin"', "Content-Type": "text/plain"}, b"Login required\n")
            )  # fmt: skip

        hardened = on("web-headers")

        def secure_page(_path: str) -> Response:
            cookie = "sid=lab; Path=/; HttpOnly; SameSite=Lax" + ("; Secure" if hardened else "")
            headers = {
                "Server": "nginx" if hardened else "nginx/1.18.0",
                "Content-Type": "text/html",
                "Set-Cookie": cookie,
            }
            return 200, headers | (_HARDENED if hardened else {}), _page("Corp Customer Portal")

        def plain_page(path: str) -> Response:
            if hardened:
                return 301, {"Server": "nginx", "Location": f"https://192.0.2.10{path}"}, b""
            return (
                200,
                {"Server": "nginx/1.18.0", "Content-Type": "text/html"},
                _page("Corp Customer Portal"),
            )

        web_tls = (
            self._certificate("web-new", "web01.corp.example", "192.0.2.10", False)
            if on("web-cert")
            else self._certificate("web-old", "web01.corp.example", "192.0.2.10", True)
        )
        web = LabHost("192.0.2.10", "web01", "Linux (Ubuntu)", "Public web server")
        web.tcp = {22: ssh, 80: _http(plain_page), 443: _tls(web_tls, _http(secure_page))}

        database = LabHost("192.0.2.20", "db01", "Linux (Debian)", "Database and cache server")
        database.tcp = {
            22: _banner(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"),
            5432: _dialog(b"", _postgres),
            6379: _redis(on("redis-auth")),
        }
        if not on("memcached-bind"):
            database.tcp[11211] = _dialog(b"", _memcached)

        files = LabHost("192.0.2.30", "files01", "Windows Server", "File transfer and mail relay")
        files.tcp = {
            25: _smtp(on("smtp-tls")),
            80: _http(lambda _p: (200, {"Server": "Microsoft-IIS/10.0", "Content-Type": "text/html", "X-Powered-By": "ASP.NET"}, _page("IIS Windows Server"))),
            3389: _silent,
        }  # fmt: skip
        if on("ftp-off"):
            files.tcp[22] = _banner(b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n")
        else:
            files.tcp[21] = _banner(b"220 Microsoft FTP Service\r\n")

        vault_tls = self._certificate("vault", "vault01.corp.example", "192.0.2.40", False)
        vault = LabHost(
            "192.0.2.40",
            "vault01",
            "Linux (hardened)",
            "Backup vault behind a firewall",
            filtered=True,
        )
        vault.tcp = {
            443: _tls(vault_tls, _http(lambda _p: (200, {"Content-Type": "text/html"} | _HARDENED, _page("Vault")))),
            2222: _banner(b"SSH-2.0-OpenSSH_9.9\r\n"),
        }  # fmt: skip

        zone = _zone()

        def dns_tcp(conn: socket.socket) -> None:
            size = struct.unpack(">H", conn.recv(2))[0]
            reply = _dns_answer(zone, conn.recv(size))
            conn.sendall(struct.pack(">H", len(reply)) + reply)

        def dns_udp(conn: socket.socket) -> None:
            conn.send(_dns_answer(zone, conn.recv(4096)))

        name_server = LabHost(DNS_ADDRESS, "ns1", "Linux (Alpine)", "Internal DNS server")
        name_server.tcp, name_server.udp = {53: dns_tcp}, {53: dns_udp}
        self.hosts = {h.address: h for h in (router, web, database, files, vault, name_server)}

    # -- Transport ---------------------------------------------------------------------------

    def _host(self, address: str, wait: float) -> LabHost:
        if ipaddress.ip_address(address) not in _SUBNET:
            raise OSError(errno.ENETUNREACH, "Outside the simulated network")
        host = self.hosts.get(address)
        if host is None:
            time.sleep(min(wait, SILENT_WAIT))
            raise TimeoutError("timed out")
        return host

    def _serve(self, handler: Handler, server: socket.socket) -> None:
        def run() -> None:
            with server:
                try:
                    server.settimeout(5)
                    handler(server)
                except (OSError, struct.error, IndexError):
                    pass  # the client went away or sent something the emulator does not speak

        with self._lock:
            self.connections += 1
        threading.Thread(target=run, daemon=True, name="pq-lab").start()

    def connect_tcp(self, address: str, port: int, timeout: float) -> socket.socket:
        host = self._host(address, timeout)
        handler = host.tcp.get(port)
        if handler is None:
            if host.filtered:
                time.sleep(min(timeout, SILENT_WAIT))
                raise TimeoutError("timed out")
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        client, server = socket.socketpair()
        client.settimeout(timeout)
        self._serve(handler, server)
        return client

    def connect_udp(self, address: str, port: int) -> socket.socket:
        host = self._host(address, SILENT_WAIT)
        handler = host.udp.get(port)
        if handler is None and not host.filtered:
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Port unreachable")
        client, server = _datagram_pair()
        if handler is None:
            handler = _silent
        self._serve(handler, server)
        return client

    def resolver(self, host: str, *_args: Any, **_kwargs: Any) -> list[tuple[Any, ...]]:
        """Stand-in for ``socket.getaddrinfo`` that only knows lab names and lab addresses."""
        by_name = {f"{h.name}.{LAB_DOMAIN}": h.address for h in self.hosts.values()}
        address = by_name.get(host) or by_name.get(f"{host}.{LAB_DOMAIN}")
        if address is None:
            try:
                address = str(ipaddress.ip_address(host))
            except ValueError:
                raise socket.gaierror(socket.EAI_NONAME, "Not a lab host name") from None
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]

    def close(self) -> None:
        self._directory.cleanup()


def _datagram_pair() -> tuple[socket.socket, socket.socket]:
    if sys.platform != "win32":
        return socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    # Windows has no datagram socketpair: join two loopback sockets to each other only.
    one = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    two = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    one.bind(("127.0.0.1", 0))
    two.bind(("127.0.0.1", 0))
    one.connect(two.getsockname())
    two.connect(one.getsockname())
    return one, two


def lab_context(
    network: LabNetwork, opts: ScanOptions, cancel: threading.Event | None = None
) -> ScanContext:
    """A scan context that can only reach the simulated network."""
    return ScanContext(
        scope=Scope([LAB_NETWORK], True, resolver=network.resolver),
        timeout=opts.timeout,
        retries=0,
        rate=0,
        cancel=cancel or threading.Event(),
        max_response_bytes=opts.max_response_bytes,
        transport=network,
    )


def assess_lab(
    network: LabNetwork,
    targets: list[str],
    opts: ScanOptions,
    progress: Progress | None = None,
    cancel: threading.Event | None = None,
) -> Assessment:
    """Run the normal assessment engine against the simulated network.

    No authorization prompt is needed because nothing outside this process can be reached. A
    target outside the lab range is refused. Results are always marked ``synthetic``.
    """
    for target in targets:
        try:
            inside = ipaddress.ip_network(target, strict=False).subnet_of(_SUBNET)  # type: ignore[arg-type]
        except (ValueError, TypeError):
            inside = target.removesuffix(f".{LAB_DOMAIN}") in {
                h.name for h in network.hosts.values()
            }
        if not inside:
            raise ScopeError(
                f"{target} is not part of the lab",
                hint=f"The sandbox only reaches {LAB_NETWORK}. Use Recon for real systems.",
            )
    context = lab_context(network, opts, cancel)
    assert context.scope is not None
    endpoints = expand_targets(targets, context.scope, max_hosts=256)
    result = run_assessment("lab", targets, endpoints, opts, context, [LAB_NETWORK], progress)
    result.synthetic = True
    result.limitations.insert(
        0,
        f"SIMULATED LAB: results describe emulated hosts, not real systems. Generated {datetime.now(UTC):%Y-%m-%d}.",
    )
    return result
