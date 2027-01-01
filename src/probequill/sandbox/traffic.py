"""Deterministic packet captures for the exercises. Built in memory; nothing is transmitted.

Addresses come from documentation ranges (RFC 5737) and names from reserved domains (RFC 2606).
Checksums and lengths are correct, so the files open cleanly in any other analyzer.
"""

from __future__ import annotations

import base64
import ipaddress
import random
import struct
from collections.abc import Callable

from probequill.icmp import checksum
from probequill.packets.pcapio import LINK_ETHERNET, Packet

CLIENT, GATEWAY, DNS = "192.0.2.101", "192.0.2.1", "192.0.2.53"
START = 1_767_260_000.0
_MACS = {
    "192.0.2.1": "02:00:5e:00:02:01", "192.0.2.10": "02:00:5e:00:02:10",
    "192.0.2.20": "02:00:5e:00:02:20", "192.0.2.30": "02:00:5e:00:02:30",
    "192.0.2.53": "02:00:5e:00:02:53", "192.0.2.101": "02:00:5e:00:02:65",
    "192.0.2.66": "02:00:5e:00:02:42",
}  # fmt: skip
SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def _mac_for(address: str) -> str:
    return _MACS.get(address, _MACS[GATEWAY])  # off-segment traffic passes through the gateway


class TrafficBuilder:
    """Appends well-formed frames to a list while advancing a simulated clock."""

    def __init__(self, seed: int) -> None:
        self.random = random.Random(seed)
        self.packets: list[Packet] = []
        self.now = START

    def wait(self, seconds: float) -> None:
        self.now += seconds

    def frame(self, destination: str, source: str, kind: int, body: bytes) -> None:
        data = _mac(destination) + _mac(source) + struct.pack(">H", kind) + body
        self.packets.append(
            Packet(len(self.packets) + 1, round(self.now, 6), LINK_ETHERNET, data, len(data))
        )
        self.now += self.random.uniform(0.0004, 0.004)

    def ip(self, source: str, destination: str, protocol: int, body: bytes) -> None:
        head = struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.random.randrange(65536), 0x4000, 64, protocol, 0,
            ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(destination).packed,
        )  # fmt: skip
        head = head[:10] + struct.pack(">H", checksum(head)) + head[12:]
        self.frame(_mac_for(destination), _mac_for(source), 0x0800, head + body)

    def _sum(self, source: str, destination: str, protocol: int, segment: bytes) -> int:
        pseudo = ipaddress.IPv4Address(source).packed + ipaddress.IPv4Address(destination).packed
        return checksum(pseudo + struct.pack(">BBH", 0, protocol, len(segment)) + segment)

    def tcp(
        self,
        source: str,
        sport: int,
        destination: str,
        dport: int,
        seq: int,
        ack: int,
        flags: int,
        data: bytes = b"",
    ) -> None:
        def build(check: int) -> bytes:
            return (
                struct.pack(
                    ">HHIIHHHH",
                    sport,
                    dport,
                    seq % 2**32,
                    ack % 2**32,
                    0x5000 | flags,
                    64240,
                    check,
                    0,
                )
                + data
            )

        self.ip(source, destination, 6, build(self._sum(source, destination, 6, build(0))))

    def udp(self, source: str, sport: int, destination: str, dport: int, data: bytes) -> None:
        head = struct.pack(">HHHH", sport, dport, 8 + len(data), 0)
        check = self._sum(source, destination, 17, head + data) or 0xFFFF
        self.ip(source, destination, 17, head[:6] + struct.pack(">H", check) + data)

    def arp(self, opcode: int, sender_mac: str, sender: str, target_mac: str, target: str) -> None:
        body = (
            struct.pack(">HHBBH", 1, 0x0800, 6, 4, opcode)
            + _mac(sender_mac)
            + ipaddress.IPv4Address(sender).packed
        )
        body += _mac(target_mac) + ipaddress.IPv4Address(target).packed
        self.frame("ff:ff:ff:ff:ff:ff" if opcode == 1 else target_mac, sender_mac, 0x0806, body)

    def dns(
        self, name: str, answer: str | None, client: str = CLIENT, kind: int = 1, rcode: int = 0
    ) -> None:
        ident, port = self.random.randrange(65536), self.random.randrange(49152, 65535)
        question = (
            b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
            + b"\0"
            + struct.pack(">HH", kind, 1)
        )
        self.udp(client, port, DNS, 53, struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + question)
        self.wait(0.012)
        record = b""
        if answer is not None:
            raw = (
                ipaddress.ip_address(answer).packed
                if kind == 1
                else bytes([len(answer)]) + answer.encode()
            )
            record = struct.pack(">HHHIH", 0xC00C, kind, 1, 300, len(raw)) + raw
        header = struct.pack(">6H", ident, 0x8180 | rcode, 1, 1 if record else 0, 0, 0)
        self.udp(DNS, 53, client, port, header + question + record)

    def session(
        self,
        client: str,
        server: str,
        port: int,
        script: list[tuple[str, bytes]],
        sport: int | None = None,
    ) -> None:
        """A complete TCP connection. ``script`` holds ("c"|"s", data) turns."""
        sport = sport or self.random.randrange(49152, 65535)
        mine, theirs = self.random.randrange(2**31), self.random.randrange(2**31)
        self.tcp(client, sport, server, port, mine, 0, SYN)
        self.tcp(server, port, client, sport, theirs, mine + 1, SYN | ACK)
        mine, theirs = mine + 1, theirs + 1
        self.tcp(client, sport, server, port, mine, theirs, ACK)
        for side, data in script:
            for start in range(0, len(data), 1400):
                part = data[start : start + 1400]
                if side == "c":
                    self.tcp(client, sport, server, port, mine, theirs, PSH | ACK, part)
                    mine += len(part)
                else:
                    self.tcp(server, port, client, sport, theirs, mine, PSH | ACK, part)
                    theirs += len(part)
            if side == "c":
                self.tcp(server, port, client, sport, theirs, mine, ACK)
            else:
                self.tcp(client, sport, server, port, mine, theirs, ACK)
        self.tcp(client, sport, server, port, mine, theirs, FIN | ACK)
        self.tcp(server, port, client, sport, theirs, mine + 1, FIN | ACK)
        self.tcp(client, sport, server, port, mine + 1, theirs + 1, ACK)


def _client_hello(name: str, rng: random.Random) -> bytes:
    host = name.encode()
    sni = struct.pack(">HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
    versions = struct.pack(">HHBHH", 43, 5, 4, 0x0304, 0x0303)
    body = (
        b"\x03\x03"
        + rng.randbytes(32)
        + b"\0"
        + struct.pack(">H6s", 6, bytes.fromhex("130113021303"))
        + b"\x01\0"
    )
    body += struct.pack(">H", len(sni + versions)) + sni + versions
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(shake)) + shake


def _tls_script(name: str, rng: random.Random, size: int = 1800) -> list[tuple[str, bytes]]:
    body = (
        b"\x03\x03" + rng.randbytes(32) + b"\0\x13\x01\0" + struct.pack(">HHHH", 6, 43, 2, 0x0304)
    )
    hello = b"\x02" + len(body).to_bytes(3, "big") + body
    opaque = rng.randbytes(size)
    return [
        ("c", _client_hello(name, rng)),
        ("s", b"\x16\x03\x03" + struct.pack(">H", len(hello)) + hello),
        ("c", b"\x17\x03\x03" + struct.pack(">H", 200) + rng.randbytes(200)),
        ("s", b"\x17\x03\x03" + struct.pack(">H", size) + opaque),
    ]


def _background(b: TrafficBuilder, rounds: int = 2) -> None:
    for index in range(rounds):
        site, address = (("www.example.com", "203.0.113.80"), ("mail.example.net", "203.0.113.25"))[
            index % 2
        ]
        b.dns(site, address)
        b.wait(0.03)
        b.session(CLIENT, address, 443, _tls_script(site, b.random))
        b.wait(b.random.uniform(0.8, 2.5))


def web_browsing() -> list[Packet]:
    """Beginner: ARP, DNS, plaintext HTTP, and TLS side by side."""
    b = TrafficBuilder(1)
    b.arp(1, _MACS[CLIENT], CLIENT, "00:00:00:00:00:00", GATEWAY)
    b.arp(2, _MACS[GATEWAY], GATEWAY, _MACS[CLIENT], CLIENT)
    b.dns("intranet.corp.example", "192.0.2.10")
    page = b"<html><head><title>Staff Intranet</title></head><body>Cafeteria menu</body></html>"
    b.session(
        CLIENT, "192.0.2.10", 80,
        [
            ("c", b"GET /menu.html HTTP/1.1\r\nHost: intranet.corp.example\r\nUser-Agent: LabBrowser/5.0\r\n\r\n"),
            ("s", b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(page) + page),
        ],
    )  # fmt: skip
    b.wait(1.4)
    _background(b)
    b.dns("printer.corp.example", None, rcode=3)
    return b.packets


def ftp_login() -> list[Packet]:
    """Beginner: a user logs in over FTP and the password is readable."""
    b = TrafficBuilder(2)
    _background(b, 1)
    b.session(
        CLIENT, "192.0.2.30", 21,
        [
            ("s", b"220 Microsoft FTP Service\r\n"), ("c", b"USER j.rivera\r\n"),
            ("s", b"331 Password required\r\n"), ("c", b"PASS Autumn-Leaves-42\r\n"),
            ("s", b"230 User logged in.\r\n"), ("c", b"RETR payroll-q4.xlsx\r\n"),
            ("s", b"150 Opening data connection.\r\n"), ("s", b"226 Transfer complete.\r\n"),
            ("c", b"QUIT\r\n"), ("s", b"221 Goodbye.\r\n"),
        ],
    )  # fmt: skip
    _background(b, 2)
    return b.packets


SCANNED_OPEN = (22, 5432, 6379)


def port_scan() -> list[Packet]:
    """Intermediate: one host probes another; three ports answer."""
    b = TrafficBuilder(3)
    _background(b, 1)
    ports = [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        135,
        139,
        143,
        443,
        445,
        993,
        1433,
        3306,
        3389,
        5432,
        5900,
        6379,
        8080,
        8443,
        9200,
        11211,
        27017,
    ]
    b.random.shuffle(ports)
    for port in ports:
        sport, seq = b.random.randrange(49152, 65535), b.random.randrange(2**31)
        b.tcp("192.0.2.66", sport, "192.0.2.20", port, seq, 0, SYN)
        if port in SCANNED_OPEN:
            b.tcp(
                "192.0.2.20",
                port,
                "192.0.2.66",
                sport,
                b.random.randrange(2**31),
                seq + 1,
                SYN | ACK,
            )
            b.tcp("192.0.2.66", sport, "192.0.2.20", port, seq + 1, 0, RST)
        else:
            b.tcp("192.0.2.20", port, "192.0.2.66", sport, 0, seq + 1, RST | ACK)
        b.wait(0.05)
    _background(b, 1)
    return b.packets


def arp_spoof() -> list[Packet]:
    """Intermediate: a second device claims the gateway's address."""
    b = TrafficBuilder(4)
    b.arp(1, _MACS[CLIENT], CLIENT, "00:00:00:00:00:00", GATEWAY)
    b.arp(2, _MACS[GATEWAY], GATEWAY, _MACS[CLIENT], CLIENT)
    _background(b, 2)
    for _ in range(6):
        b.arp(2, _MACS["192.0.2.66"], GATEWAY, _MACS[CLIENT], CLIENT)
        b.wait(2.0)
    _background(b, 1)
    return b.packets


TUNNEL_SECRET = "FLAG{dns-carries-data}"  # noqa: S105 - exercise flag


def dns_tunnel() -> list[Packet]:
    """Advanced: data leaves the network inside DNS query names."""
    b = TrafficBuilder(5)
    _background(b, 2)
    filler = b.random.randbytes(620)
    message = base64.b32encode(TUNNEL_SECRET.encode() + b"\n" + filler).decode().rstrip("=").lower()
    for index, start in enumerate(range(0, len(message), 40)):
        b.dns(f"{message[start : start + 40]}.{index:02d}.updates-cdn.example", "ok", kind=16)
        b.wait(0.4)
        if index % 9 == 4:
            _background(b, 1)
    return b.packets


def incident() -> list[Packet]:
    """Advanced: password guessing against FTP, a successful login, then a beacon."""
    b = TrafficBuilder(6)
    _background(b, 1)
    attacker = "198.51.100.23"
    for guess in (
        "admin",
        "password",
        "letmein",
        "welcome1",
        "qwerty",
        "summer",
        "files01",
        "backup",
    ):
        b.session(
            attacker, "192.0.2.30", 21,
            [("s", b"220 Microsoft FTP Service\r\n"), ("c", b"USER backup\r\n"), ("s", b"331 Password required\r\n"),
             ("c", f"PASS {guess}\r\n".encode()), ("s", b"530 User cannot log in.\r\n")],
        )  # fmt: skip
        b.wait(0.7)
    b.session(
        attacker, "192.0.2.30", 21,
        [("s", b"220 Microsoft FTP Service\r\n"), ("c", b"USER backup\r\n"), ("s", b"331 Password required\r\n"),
         ("c", b"PASS backup2026\r\n"), ("s", b"230 User logged in.\r\n"), ("c", b"STOR svchost-update.exe\r\n"),
         ("s", b"226 Transfer complete.\r\n")],
    )  # fmt: skip
    b.wait(20)
    for _ in range(10):
        began = b.now
        b.session(
            "192.0.2.30",
            "203.0.113.66",
            8443,
            _tls_script("telemetry.updates-cdn.example", b.random, 120),
        )
        b.now = began + 30 + b.random.uniform(-0.8, 0.8)
    _background(b, 1)
    return b.packets


CAPTURES: dict[str, tuple[str, Callable[[], list[Packet]]]] = {
    "web-browsing": ("Ordinary browsing (ARP, DNS, HTTP, TLS)", web_browsing),
    "ftp-login": ("File transfer with a login", ftp_login),
    "port-scan": ("Unusual connection attempts", port_scan),
    "arp-spoof": ("Gateway trouble on the local segment", arp_spoof),
    "dns-tunnel": ("Chatty DNS client", dns_tunnel),
    "incident": ("Incident on files01", incident),
}
