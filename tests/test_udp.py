from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Callable, Iterator

import pytest

from probequill.dnsutil import build_query, parse_txt_answer
from probequill.errors import UsageError
from probequill.udp import (
    parse_dns_response,
    parse_ntp_response,
    probe_udp_one,
    scan_udp,
)
from tests.conftest import LOCAL


@pytest.fixture
def udp_server() -> Iterator[Callable[[Callable[[bytes], bytes | None]], int]]:
    sockets: list[socket.socket] = []

    def start(respond: Callable[[bytes], bytes | None]) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)

        def loop() -> None:
            while True:
                try:
                    data, peer = sock.recvfrom(2048)
                except OSError:
                    return
                answer = respond(data)
                if answer is not None:
                    sock.sendto(answer, peer)

        threading.Thread(target=loop, daemon=True).start()
        return int(sock.getsockname()[1])

    yield start
    for sock in sockets:
        sock.close()


def dns_refused(data: bytes) -> bytes | None:
    if len(data) < 12:
        return None
    return data[:2] + struct.pack(">HHHHH", 0x8185, 1, 0, 0, 0) + data[12:]


def test_dns_response_parsing_requires_matching_id_and_qr():
    query_id, _packet = build_query()
    good = struct.pack(">HHHHHH", query_id, 0x8180, 1, 1, 0, 0)
    assert "NOERROR" in parse_dns_response(good, query_id)
    assert parse_dns_response(good, query_id ^ 1) is None
    not_response = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    assert parse_dns_response(not_response, query_id) is None
    assert parse_dns_response(b"\x00", query_id) is None


def test_ntp_parsing():
    server_reply = bytes([0x24, 2]) + bytes(46)  # VN=4, mode=4 (server), stratum 2
    assert "stratum 2" in parse_ntp_response(server_reply)
    assert parse_ntp_response(bytes([0x23]) + bytes(47)) is None  # client mode
    assert parse_ntp_response(b"short") is None


def test_txt_answer_parsing_is_bounds_checked():
    assert parse_txt_answer(b"\x00" * 5) is None
    assert parse_txt_answer(b"\xff" * 40) is None


def test_generic_response_is_open(udp_server):
    port = udp_server(lambda data: b"pong")
    result = probe_udp_one(LOCAL, port, timeout=1.0)
    assert result.state == "open" and result.response_bytes == 4
    assert "not validated" in result.reason


def test_silence_is_open_filtered_never_open(udp_server):
    port = udp_server(lambda data: None)
    result = probe_udp_one(LOCAL, port, timeout=0.3)
    assert result.state == "open|filtered"


def test_closed_port_from_icmp(closed_port):
    result = probe_udp_one(LOCAL, closed_port, timeout=0.5)
    assert result.state == "closed"


def test_dns_on_nonstandard_port_needs_all_probes(udp_server):
    port = udp_server(dns_refused)
    assert probe_udp_one(LOCAL, port, timeout=0.3).state == "open|filtered"
    found = probe_udp_one(LOCAL, port, timeout=0.5, all_probes=True)
    assert found.state == "open" and found.service == "dns"
    assert "rcode=REFUSED" in (found.evidence or "")


def test_scan_udp_limits_and_order(udp_server, closed_port):
    port = udp_server(lambda data: b"x")
    results = scan_udp(LOCAL, [port, closed_port], timeout=0.5, workers=2)
    assert [r.port for r in results] == sorted([port, closed_port])
    with pytest.raises(UsageError):
        scan_udp(LOCAL, list(range(1, 131)))
    with pytest.raises(UsageError):
        scan_udp(LOCAL, [53], workers=200)


def test_windows_style_reset_means_closed(monkeypatch):
    """Windows turns ICMP port unreachable into WSAECONNRESET on recv()."""
    from probequill import udp

    class Reset:
        __enter__ = lambda self: self  # noqa: E731
        __exit__ = lambda *_a: None  # noqa: E731
        settimeout = send = lambda *_a: None

        def recv(self, _size):
            raise ConnectionResetError(10054, "reset")

    monkeypatch.setattr(udp, "open_udp", lambda *_a: Reset())
    assert probe_udp_one(LOCAL, 9, timeout=0.2).state == "closed"
