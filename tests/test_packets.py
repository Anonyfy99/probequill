"""Capture files, dissection, filters, streams and detections. All traffic is generated."""

from __future__ import annotations

import random
import struct

import pytest

from probequill.packets.analysis import analyze, conversations, detect, follow_stream
from probequill.packets.dissect import dissect
from probequill.packets.filters import FilterError, compile_filter
from probequill.packets.pcapio import (
    CaptureError,
    CaptureNotes,
    Packet,
    PcapTail,
    encode_pcap,
    read_capture,
)
from probequill.sandbox.traffic import CAPTURES, TrafficBuilder

CLIENT, SERVER = "192.0.2.100", "192.0.2.10"
SYN, RST, PSH, ACK = 2, 4, 8, 16


def decode(builder):
    return [dissect(p) for p in builder.packets]


def select(packets, text):
    return [p.packet.number for p in packets if compile_filter(text)(p)]


@pytest.fixture(scope="module")
def captures():
    return {name: [dissect(p) for p in make[1]()] for name, make in CAPTURES.items()}


# -- files -------------------------------------------------------------------------------------


def block(kind, body, endian="<"):
    body += b"\0" * (-len(body) % 4)
    size = struct.pack(endian + "I", 12 + len(body))
    return struct.pack(endian + "I", kind) + size + body + size


def pcapng(packets, endian="<", tsresol=None):
    section = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    option = b"" if tsresol is None else struct.pack(endian + "HHB3x", 9, 1, tsresol) + bytes(4)
    out = block(0x0A0D0D0A, section, endian)
    out += block(1, struct.pack(endian + "HHI", 1, 0, 0) + option, endian)
    out += block(0x99, b"unknown block type", endian)
    for stamp, data in packets:
        head = struct.pack(endian + "5I", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(data), len(data))
        out += block(6, head + data, endian)
    return out


def test_pcap_round_trip(tmp_path):
    original = CAPTURES["web-browsing"][1]()
    path = tmp_path / "a.pcap"
    path.write_bytes(encode_pcap(original))
    loaded = list(read_capture(path))
    assert [(p.number, p.data, p.original_length) for p in loaded] == [
        (p.number, p.data, p.original_length) for p in original
    ]
    assert all(abs(a.timestamp - b.timestamp) < 2e-6 for a, b in zip(loaded, original, strict=True))


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize(("tsresol", "scale"), [(None, 10**6), (9, 10**9), (0x80 | 10, 2**10)])
def test_pcapng_byte_order_and_resolution(tmp_path, endian, tsresol, scale):
    path = tmp_path / "a.pcapng"
    path.write_bytes(pcapng([(1_700_000_000 * scale, b"abcde")], endian, tsresol))
    (packet,) = read_capture(path)
    assert packet.data == b"abcde" and packet.timestamp == 1_700_000_000


@pytest.mark.parametrize("make", [encode_pcap, lambda p: pcapng([(1, x.data) for x in p])])
def test_truncated_file_keeps_complete_packets(tmp_path, make):
    packets = CAPTURES["ftp-login"][1]()
    path, notes = tmp_path / "a", CaptureNotes()
    path.write_bytes(make(packets)[:-7])
    assert len(list(read_capture(path, notes))) == len(packets) - 1
    assert len(notes.messages) == 1


def test_oversized_length_is_refused_before_allocation(tmp_path):
    path = tmp_path / "a.pcap"
    path.write_bytes(encode_pcap([]) + struct.pack("<IIII", 0, 0, 0xFFFFFFF0, 0xFFFFFFF0))
    with pytest.raises(CaptureError, match="claims"):
        list(read_capture(path))
    path.write_bytes(b"GIF89a")
    with pytest.raises(CaptureError, match="not a pcap"):
        list(read_capture(path))


def test_tail_accepts_any_chunking():
    data = encode_pcap(CAPTURES["ftp-login"][1]())
    tail, rng, seen, offset = PcapTail(), random.Random(1), 0, 0
    while offset < len(data):
        step = rng.randint(1, 90)
        seen += len(tail.feed(data[offset : offset + step]))
        offset += step
    assert seen == len(CAPTURES["ftp-login"][1]()) and tail.pending == 0


def test_corrupted_files_never_raise_anything_else(tmp_path):
    rng, path = random.Random(7), tmp_path / "fuzz"
    sources = [encode_pcap(CAPTURES["web-browsing"][1]()[:20])]
    sources.append(pcapng([(i, p.data) for i, p in enumerate(CAPTURES["web-browsing"][1]()[:20])]))
    for round_number in range(600):
        data = bytearray(sources[round_number % 2])
        for _ in range(rng.randint(1, 12)):
            data[rng.randrange(4, len(data))] = rng.randrange(256)
        path.write_bytes(data)
        try:
            for packet in read_capture(path):
                dissect(packet)
        except CaptureError:
            pass


# -- dissection --------------------------------------------------------------------------------


def test_dissector_survives_damaged_packets(captures):
    """Hostile bytes may make a packet 'malformed' but must never raise."""
    rng = random.Random(3)
    frames = [p.packet.data for name in captures for p in captures[name][::3]]
    for index in range(6000):
        data = bytearray(frames[index % len(frames)])
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        data = data[: rng.randint(0, len(data))]
        packet = dissect(
            Packet(1, 0.0, rng.choice((0, 1, 1, 1, 101, 113, 999)), bytes(data), len(data))
        )
        packet.fields()
        assert all(x.offset + x.length <= len(data) for x in packet.layers)


def test_generated_packets_have_valid_checksums(captures):
    assert not [p for name in captures for p in captures[name] if p.malformed]


def test_known_ipv6_udp_dns_packet():
    question = b"\x07example\x03com\0" + struct.pack(">HH", 28, 1)
    dns = struct.pack(">6H", 0x1234, 0x0100, 1, 0, 0, 0) + question
    udp = struct.pack(">HHHH", 40000, 53, 8 + len(dns), 0) + dns
    source, target = (
        b"\x20\x01\x0d\xb8" + bytes(11) + b"\1",
        b"\x20\x01\x0d\xb8" + bytes(11) + b"\2",
    )
    ip = struct.pack(">IHBB", 0x60000000, len(udp), 17, 64) + source + target
    packet = dissect(Packet(1, 0.0, 1, bytes(12) + b"\x86\xdd" + ip + udp, 14 + len(ip + udp)))
    assert (packet.source, packet.destination, packet.protocol) == (
        "2001:db8::1",
        "2001:db8::2",
        "DNS",
    )
    assert packet.layer("dns").get("dns.qry.name") == "example.com"


def test_dns_compression_loop_ends():
    builder = TrafficBuilder(1)
    message = struct.pack(">6H", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
    builder.udp(CLIENT, 40000, SERVER, 53, message)
    (packet,) = decode(builder)
    assert packet.malformed or packet.protocol == "UDP"


# -- filters -----------------------------------------------------------------------------------


def test_filters(captures):
    packets = captures["web-browsing"]
    every = [p.packet.number for p in packets]
    assert select(packets, "") == every
    dns = select(packets, "dns")
    assert dns and sorted(dns + select(packets, "!dns")) == every
    assert select(packets, "dns || http") == sorted(dns + select(packets, "http"))
    assert select(packets, "not (dns or http)") == select(packets, "!dns && !http")
    assert select(packets, 'http.request.method == "GET"')
    assert select(packets, "ip.addr == 192.0.2.0/24 && udp.port == 53") == dns
    assert select(packets, "frame.len > 1000") and not select(packets, "frame.len > 99999")


def test_every_field_the_dissector_produces_can_be_filtered(captures):
    seen = {name for packets in captures.values() for p in packets for name in p.fields()}
    for name in seen:
        compile_filter(name)
    with pytest.raises(FilterError) as caught:
        compile_filter("tcp.dstprt == 80")
    assert "tcp.dstport" in str(caught.value.hint)


@pytest.mark.parametrize(
    "text", ["dns &&", "(dns", "ip.src ==", "== 5", "dns)", "nosuch.field == 1", "ip.src = 1"]
)
def test_bad_filters_explain_themselves(text):
    with pytest.raises(FilterError) as caught:
        compile_filter(text)
    assert str(caught.value)


def test_deeply_nested_filter_is_refused_cleanly():
    with pytest.raises(FilterError):
        compile_filter("(" * 5000 + "dns" + ")" * 5000)


# -- streams -----------------------------------------------------------------------------------


def stream(*segments):
    builder = TrafficBuilder(1)
    builder.tcp(CLIENT, 5000, SERVER, 80, 2**32 - 3, 0, SYN)
    for offset, data in segments:
        builder.tcp(CLIENT, 5000, SERVER, 80, 2**32 - 2 + offset, 1, PSH | ACK, data)
    packets = decode(builder)
    return follow_stream(packets, packets[0])


def test_stream_reorders_and_drops_retransmissions_across_wraparound():
    assert stream((0, b"abc"), (6, b"ghi"), (3, b"def"), (0, b"abc"), (2, b"cdefghijk")) == [
        (True, b"abcdefghijk")
    ]


def test_stream_marks_gaps():
    ((client, data),) = stream((0, b"abc"), (10, b"xyz"))
    assert client and data == b"abc\n[7 bytes not captured]\nxyz"


# -- detections --------------------------------------------------------------------------------

EXPECTED = {
    "web-browsing": [],
    "ftp-login": ["PQ-NET-010"],
    "port-scan": ["PQ-NET-001"],
    "arp-spoof": ["PQ-NET-020"],
    "dns-tunnel": ["PQ-NET-030"],
    "incident": ["PQ-NET-010", "PQ-NET-040", "PQ-NET-050"],
}


@pytest.mark.parametrize("name", CAPTURES)
def test_expected_alerts(captures, name):
    assert [o.rule_id for o in detect(captures[name])] == EXPECTED[name]


def test_alerts_never_contain_passwords(captures):
    text = str(detect(captures["ftp-login"]) + detect(captures["incident"]))
    assert "Autumn-Leaves-42" not in text and "letmein" not in text


def test_evidence_points_at_real_packets(captures):
    for name, packets in captures.items():
        numbers = {p.packet.number for p in packets}
        for item in detect(packets):
            assert item.packets and set(item.packets) <= numbers, name


def test_only_proven_facts_are_called_verified(captures):
    found = [o for name in captures for o in detect(captures[name])]
    assert {o.rule_id for o in found if o.certainty == "verified"} == {"PQ-NET-010"}


def test_ordinary_behaviour_raises_no_alert():
    builder = TrafficBuilder(5)
    for index in range(40):  # one client, one port, irregular timing
        builder.tcp(CLIENT, 50000 + index, SERVER, 443, 1, 0, SYN)
        builder.wait(builder.random.uniform(0.1, 90))
    for index in range(200):  # many short names below one domain
        builder.dns(f"img{index}.cdn.example", "192.0.2.10")
    for port in range(1, 30):  # many ports, but spread over hours
        builder.tcp(CLIENT, 60000, SERVER, port, 1, 0, SYN)
        builder.wait(600)
    assert detect(decode(builder)) == []


def test_host_sweep_is_detected():
    builder = TrafficBuilder(5)
    for index in range(1, 60):
        builder.tcp(CLIENT, 50000 + index, f"198.51.100.{index}", 445, 1, 0, SYN)
    (alert,) = detect(decode(builder))
    assert alert.rule_id == "PQ-NET-002" and alert.certainty == "hypothesis"


def test_statistics_add_up(captures):
    packets = captures["incident"]
    report = analyze(packets)
    assert report.packets == len(packets) == sum(report.protocols.values())
    assert report.bytes == sum(p.packet.original_length for p in packets)
    assert sum(c.packets for c in conversations(packets)) <= report.packets
    assert analyze([]).packets == 0
