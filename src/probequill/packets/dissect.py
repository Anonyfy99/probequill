"""Protocol dissection: bytes in, a tree of labelled fields with byte offsets out.

Every layer keeps the offset and length of each field, so a user interface can highlight the
exact bytes behind a value. Malformed data never raises: the layer is marked ``malformed`` and the
remaining bytes are left as payload.

Application protocols are recognised from content first. Port numbers only decide which parser is
*tried*; a parser that does not recognise the payload leaves it as plain data.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from probequill.packets.pcapio import Packet

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "802.1Q", 0x88CC: "LLDP"}
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}
DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
    33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY",
    257: "CAA",
}  # fmt: skip
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
TLS_VERSIONS = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"
}  # fmt: skip
TLS_RECORDS = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data"}
TLS_HANDSHAKES = {
    1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 8: "Encrypted Extensions",
    11: "Certificate", 12: "Server Key Exchange", 14: "Server Hello Done", 16: "Client Key Exchange",
    20: "Finished",
}  # fmt: skip
ICMP_TYPES = {
    0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request",
    11: "Time exceeded",
}  # fmt: skip
ICMPV6_TYPES = {
    1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo request",
    129: "Echo reply", 133: "Router solicitation", 134: "Router advertisement",
    135: "Neighbor solicitation", 136: "Neighbor advertisement", 143: "Multicast listener report",
}  # fmt: skip
TCP_FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"),
             (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"))  # fmt: skip
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ",
                b"CONNECT ", b"TRACE ")  # fmt: skip


@dataclass(slots=True)
class Field:
    name: str  # filter name, e.g. "ip.src"
    label: str
    value: Any
    offset: int
    length: int
    display: str | None = None

    @property
    def text(self) -> str:
        return self.display if self.display is not None else str(self.value)


@dataclass(slots=True)
class Layer:
    name: str  # filter name of the protocol, e.g. "tcp"
    title: str
    offset: int
    length: int
    fields: list[Field] = field(default_factory=list)
    malformed: bool = False

    def add(
        self,
        name: str,
        label: str,
        value: Any,
        offset: int,
        length: int,
        display: str | None = None,
    ) -> None:
        self.fields.append(Field(name, label, value, offset, length, display))

    def get(self, name: str) -> Any:
        return next((f.value for f in self.fields if f.name == name), None)


@dataclass(slots=True)
class Decoded:
    """One packet, dissected. ``fields`` maps filter names to every value seen."""

    packet: Packet
    layers: list[Layer] = field(default_factory=list)
    source: str = ""
    destination: str = ""
    protocol: str = "Data"
    info: str = ""
    sport: int | None = None
    dport: int | None = None
    payload_offset: int = 0
    payload_length: int = 0

    @property
    def payload(self) -> bytes:
        """Transport-layer payload."""
        return self.packet.data[self.payload_offset : self.payload_offset + self.payload_length]

    @property
    def malformed(self) -> bool:
        return any(layer.malformed for layer in self.layers)

    def layer(self, name: str) -> Layer | None:
        return next((item for item in self.layers if item.name == name), None)

    def fields(self) -> dict[str, list[Any]]:
        values: dict[str, list[Any]] = {}
        for layer in self.layers:
            values.setdefault(layer.name, []).append(True)
            for item in layer.fields:
                values.setdefault(item.name, []).append(item.value)
        for both, one, two in (
            ("eth.addr", "eth.src", "eth.dst"),
            ("ip.addr", "ip.src", "ip.dst"),
            ("ipv6.addr", "ipv6.src", "ipv6.dst"),
            ("tcp.port", "tcp.srcport", "tcp.dstport"),
            ("udp.port", "udp.srcport", "udp.dstport"),
        ):
            merged = values.get(one, []) + values.get(two, [])
            if merged:
                values[both] = merged
        values["frame.number"] = [self.packet.number]
        values["frame.len"] = [self.packet.original_length]
        if self.malformed:
            values["malformed"] = [True]
        return values


def mac(data: bytes) -> str:
    return data.hex(":")


def printable(data: bytes, limit: int = 160) -> str:
    text = data[:limit].decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() else "·" for ch in text)


def _begin(out: Decoded, name: str, title: str, offset: int) -> Layer:
    layer = Layer(name, title, offset, max(0, len(out.packet.data) - offset))
    out.layers.append(layer)
    return layer


# -- link and network layers -------------------------------------------------------------------


def _ethernet(out: Decoded, offset: int) -> None:
    data = out.packet.data
    layer = _begin(out, "eth", "Ethernet II", offset)
    kind = struct.unpack_from(">H", data, offset + 12)[0]
    layer.add("eth.dst", "Destination", mac(data[offset : offset + 6]), offset, 6)
    layer.add("eth.src", "Source", mac(data[offset + 6 : offset + 12]), offset + 6, 6)
    out.destination, out.source = layer.fields[0].value, layer.fields[1].value
    position = offset + 14
    while kind in (0x8100, 0x88A8):
        tag, inner = struct.unpack_from(">HH", data, position)
        layer.add("vlan.id", "VLAN ID", tag & 0x0FFF, position, 2)
        kind, position = inner, position + 4
    layer.add(
        "eth.type",
        "Type",
        kind,
        position - 2,
        2,
        f"{ETHERTYPES.get(kind, 'Unknown')} (0x{kind:04x})",
    )
    layer.length = position - offset
    _network(out, kind, position)


def _network(out: Decoded, kind: int, offset: int) -> None:
    if kind == 0x0800:
        _ipv4(out, offset)
    elif kind == 0x86DD:
        _ipv6(out, offset)
    elif kind == 0x0806:
        _arp(out, offset)
    else:
        out.protocol = ETHERTYPES.get(kind, "Ethernet")
        out.info = f"Ethertype 0x{kind:04x}"


def _arp(out: Decoded, offset: int) -> None:
    data = out.packet.data
    layer = _begin(out, "arp", "Address Resolution Protocol", offset)
    out.protocol = "ARP"
    opcode = struct.unpack_from(">H", data, offset + 6)[0]
    if len(data) < offset + 28:
        raise IndexError
    sender_mac = mac(data[offset + 8 : offset + 14])
    sender = str(ipaddress.IPv4Address(data[offset + 14 : offset + 18]))
    target = str(ipaddress.IPv4Address(data[offset + 24 : offset + 28]))
    name = {1: "request", 2: "reply"}.get(opcode, "unknown")
    layer.add("arp.opcode", "Opcode", opcode, offset + 6, 2, f"{name} ({opcode})")
    layer.add("arp.src.hw", "Sender MAC", sender_mac, offset + 8, 6)
    layer.add("arp.src.ip", "Sender IP", sender, offset + 14, 4)
    layer.add("arp.dst.hw", "Target MAC", mac(data[offset + 18 : offset + 24]), offset + 18, 6)
    layer.add("arp.dst.ip", "Target IP", target, offset + 24, 4)
    layer.length = 28
    if opcode == 1:
        out.info = f"Who has {target}? Tell {sender}"
        if sender == target:
            out.info = f"Gratuitous ARP for {sender}"
    else:
        out.info = f"{sender} is at {sender_mac}"


def _ipv4(out: Decoded, offset: int) -> None:
    data = out.packet.data
    layer = _begin(out, "ip", "Internet Protocol Version 4", offset)
    first, _tos, total, ident, fragment, ttl, protocol, check = struct.unpack_from(
        ">BBHHHBBH", data, offset
    )
    size = (first & 0x0F) * 4
    if first >> 4 != 4 or size < 20 or len(data) < offset + size:
        raise IndexError
    source = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
    destination = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
    out.source, out.destination = source, destination
    more, position = bool(fragment & 0x2000), (fragment & 0x1FFF) * 8
    layer.add("ip.hdr_len", "Header length", size, offset, 1, f"{size} bytes")
    layer.add("ip.len", "Total length", total, offset + 2, 2)
    layer.add("ip.id", "Identification", ident, offset + 4, 2, f"0x{ident:04x}")
    layer.add("ip.flags.df", "Don't fragment", bool(fragment & 0x4000), offset + 6, 1)
    layer.add("ip.frag_offset", "Fragment offset", position, offset + 6, 2)
    layer.add("ip.ttl", "Time to live", ttl, offset + 8, 1)
    name = IP_PROTOCOLS.get(protocol, "Unknown")
    layer.add("ip.proto", "Protocol", protocol, offset + 9, 1, f"{name} ({protocol})")
    layer.add("ip.checksum", "Header checksum", check, offset + 10, 2, f"0x{check:04x}")
    layer.add("ip.src", "Source", source, offset + 12, 4)
    layer.add("ip.dst", "Destination", destination, offset + 16, 4)
    layer.length = size
    # Total length is 0 when the network card segments for the OS (TSO); use what was captured.
    end = min(len(data), offset + total) if total >= size else len(data)
    if position or more:
        out.protocol, out.info = "IPv4", f"Fragment of {name}, offset {position}, id 0x{ident:04x}"
        if position:
            return
    _transport(out, protocol, offset + size, end)


def _ipv6(out: Decoded, offset: int) -> None:
    data = out.packet.data
    layer = _begin(out, "ipv6", "Internet Protocol Version 6", offset)
    if len(data) < offset + 40:
        raise IndexError
    _first, length, protocol, hops = struct.unpack_from(">IHBB", data, offset)
    out.source = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
    out.destination = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
    layer.add("ipv6.plen", "Payload length", length, offset + 4, 2)
    layer.add("ipv6.hlim", "Hop limit", hops, offset + 7, 1)
    layer.add("ipv6.src", "Source", out.source, offset + 8, 16)
    layer.add("ipv6.dst", "Destination", out.destination, offset + 24, 16)
    position = offset + 40
    end = min(len(data), position + length) if length else len(data)
    while protocol in (0, 43, 44, 60):  # hop-by-hop, routing, fragment, destination options
        if protocol == 44:
            later = struct.unpack_from(">H", data, position + 2)[0] >> 3
            protocol, position = data[position], position + 8
            if later:
                out.protocol, out.info = "IPv6", "Fragment (not first)"
                return
        else:
            protocol, position = data[position], position + (data[position + 1] + 1) * 8
    name = IP_PROTOCOLS.get(protocol, "Unknown")
    layer.add("ipv6.nxt", "Next header", protocol, offset + 6, 1, f"{name} ({protocol})")
    layer.length = position - offset
    _transport(out, protocol, position, end)


def _transport(out: Decoded, protocol: int, offset: int, end: int) -> None:
    if protocol == 6:
        _tcp(out, offset, end)
    elif protocol == 17:
        _udp(out, offset, end)
    elif protocol in (1, 58):
        _icmp(out, offset, end, protocol == 58)
    else:
        out.protocol = IP_PROTOCOLS.get(protocol, "IP")
        out.info = f"IP protocol {protocol}, {max(0, end - offset)} bytes"


def _icmp(out: Decoded, offset: int, end: int, v6: bool) -> None:
    data = out.packet.data
    name = "icmpv6" if v6 else "icmp"
    out.protocol = "ICMPv6" if v6 else "ICMP"
    layer = _begin(out, name, out.protocol, offset)
    kind, code, check = struct.unpack_from(">BBH", data, offset)
    label = (ICMPV6_TYPES if v6 else ICMP_TYPES).get(kind, f"Type {kind}")
    layer.add(f"{name}.type", "Type", kind, offset, 1, f"{label} ({kind})")
    layer.add(f"{name}.code", "Code", code, offset + 1, 1)
    layer.add(f"{name}.checksum", "Checksum", check, offset + 2, 2, f"0x{check:04x}")
    out.info = label
    if kind in ((128, 129) if v6 else (0, 8)):
        ident, sequence = struct.unpack_from(">HH", data, offset + 4)
        layer.add(f"{name}.ident", "Identifier", ident, offset + 4, 2)
        layer.add(f"{name}.seq", "Sequence", sequence, offset + 6, 2)
        out.info += f" id={ident} seq={sequence}"
    elif not v6 and kind == 3:
        reason = {0: "network", 1: "host", 3: "port", 13: "administratively prohibited"}.get(code)
        out.info += f" ({reason or f'code {code}'})"
    layer.length = end - offset


def _tcp(out: Decoded, offset: int, end: int) -> None:
    data = out.packet.data
    layer = _begin(out, "tcp", "Transmission Control Protocol", offset)
    sport, dport, seq, ack, size_flags, window, check, _urgent = struct.unpack_from(
        ">HHIIHHHH", data, offset
    )
    size = (size_flags >> 12) * 4
    if size < 20 or offset + size > len(data):
        raise IndexError
    flags = size_flags & 0xFF
    names = [label for bit, label in TCP_FLAGS if flags & bit]
    out.sport, out.dport, out.protocol = sport, dport, "TCP"
    layer.add("tcp.srcport", "Source port", sport, offset, 2)
    layer.add("tcp.dstport", "Destination port", dport, offset + 2, 2)
    layer.add("tcp.seq", "Sequence number", seq, offset + 4, 4)
    layer.add("tcp.ack", "Acknowledgment number", ack, offset + 8, 4)
    layer.add("tcp.hdr_len", "Header length", size, offset + 12, 1, f"{size} bytes")
    layer.add(
        "tcp.flags", "Flags", flags, offset + 13, 1, f"{', '.join(names) or 'none'} (0x{flags:02x})"
    )
    for bit, label in TCP_FLAGS:
        name = {"RST": "reset", "PSH": "push"}.get(label, label.lower())  # Wireshark field names
        layer.add(f"tcp.flags.{name}", f"  {label}", bool(flags & bit), offset + 13, 1)
    layer.add("tcp.window", "Window", window, offset + 14, 2)
    layer.add("tcp.checksum", "Checksum", check, offset + 16, 2, f"0x{check:04x}")
    layer.length = size
    length = max(0, end - offset - size)
    layer.add("tcp.len", "Payload length", length, offset + size, length)
    out.payload_offset, out.payload_length = offset + size, length
    out.info = (
        f"{sport} → {dport} [{', '.join(names)}] Seq={seq} Ack={ack} Win={window} Len={length}"
    )
    if length:
        _application(out, (sport, dport), True)


def _udp(out: Decoded, offset: int, end: int) -> None:
    layer = _begin(out, "udp", "User Datagram Protocol", offset)
    sport, dport, length, check = struct.unpack_from(">HHHH", out.packet.data, offset)
    out.sport, out.dport, out.protocol = sport, dport, "UDP"
    layer.add("udp.srcport", "Source port", sport, offset, 2)
    layer.add("udp.dstport", "Destination port", dport, offset + 2, 2)
    layer.add("udp.length", "Length", length, offset + 4, 2)
    layer.add("udp.checksum", "Checksum", check, offset + 6, 2, f"0x{check:04x}")
    layer.length = 8
    out.payload_offset = offset + 8
    out.payload_length = max(0, min(end, offset + length if length >= 8 else end) - offset - 8)
    out.info = f"{sport} → {dport} Len={out.payload_length}"
    if out.payload_length:
        _application(out, (sport, dport), False)


# -- application layer -------------------------------------------------------------------------


def _application(out: Decoded, ports: tuple[int, int], tcp: bool) -> None:
    for parser in _TCP_PARSERS if tcp else _UDP_PARSERS:
        count, before = len(out.layers), (out.protocol, out.info)
        try:
            if parser(out, ports):
                return
        except (struct.error, IndexError, ValueError, UnicodeError):
            # Partial or unfamiliar content: drop the half-built layer and try the next parser.
            pass
        del out.layers[count:]
        out.protocol, out.info = before


def read_name(message: bytes, offset: int) -> tuple[str, int]:
    """Read a DNS name. Compression pointers must go backwards, so loops are impossible."""
    labels: list[str] = []
    after: int | None = None
    limit = offset
    while True:
        size = message[offset]
        if size == 0:
            offset += 1
            break
        if size & 0xC0 == 0xC0:
            pointer = ((size & 0x3F) << 8) | message[offset + 1]
            after = after if after is not None else offset + 2
            if pointer >= limit:
                raise ValueError("DNS compression pointer does not go backwards")
            offset = limit = pointer
            continue
        if size & 0xC0 or offset + 1 + size > len(message):
            raise ValueError("Invalid DNS label")
        raw = message[offset + 1 : offset + 1 + size]
        labels.append("".join(chr(b) if 33 <= b < 127 and b != 46 else f"\\{b:03d}" for b in raw))
        offset += 1 + size
        if sum(map(len, labels)) + len(labels) > 1024:
            raise ValueError("DNS name too long")
    return ".".join(labels) or "<root>", after if after is not None else offset


def rdata_text(message: bytes, kind: int, offset: int, length: int) -> str:
    """Human-readable record data for common types; hex for everything else."""
    data = message[offset : offset + length]
    if len(data) < length:
        raise ValueError("Truncated record")
    if kind == 1 and length == 4:
        return str(ipaddress.IPv4Address(data))
    if kind == 28 and length == 16:
        return str(ipaddress.IPv6Address(data))
    if kind in (2, 5, 12):
        return read_name(message, offset)[0]
    if kind == 15:
        return f"{struct.unpack('>H', data[:2])[0]} {read_name(message, offset + 2)[0]}"
    if kind == 6:
        primary, position = read_name(message, offset)
        contact, position = read_name(message, position)
        return f"{primary} {contact} serial {struct.unpack_from('>I', message, position)[0]}"
    if kind == 16:
        parts, position = [], 0
        while position < length:
            size = data[position]
            parts.append(data[position + 1 : position + 1 + size].decode("utf-8", "replace"))
            position += 1 + size
        return "".join(parts)
    if kind == 257 and length > 2:
        size = data[1]
        return f"{data[0]} {data[2 : 2 + size].decode('ascii', 'replace')} {data[2 + size :].decode('ascii', 'replace')}"
    return data[:64].hex()


@dataclass(frozen=True)
class Record:
    name: str
    kind: int
    ttl: int
    data: str
    offset: int
    length: int

    @property
    def type_name(self) -> str:
        return DNS_TYPES.get(self.kind, f"TYPE{self.kind}")


def parse_records(message: bytes, offset: int, count: int) -> tuple[list[Record], int]:
    records: list[Record] = []
    for _ in range(min(count, 512)):
        start = offset
        name, offset = read_name(message, offset)
        kind, _klass, ttl, length = struct.unpack_from(">HHIH", message, offset)
        offset += 10
        records.append(
            Record(
                name,
                kind,
                ttl,
                rdata_text(message, kind, offset, length),
                start,
                offset + length - start,
            )
        )
        offset += length
    return records, offset


def _dns_message(out: Decoded, start: int, message: bytes, title: str) -> bool:
    if len(message) < 12:
        return False
    ident, flags, questions, answers, _authority, _extra = struct.unpack_from(">6H", message)
    if questions > 32 or (flags >> 11) & 0xF > 6:
        return False
    layer = _begin(out, "dns", title, start)
    response, rcode = bool(flags & 0x8000), flags & 0xF
    layer.add("dns.id", "Transaction ID", ident, start, 2, f"0x{ident:04x}")
    layer.add("dns.flags.response", "Response", response, start + 2, 1)
    layer.add(
        "dns.flags.rcode", "Reply code", rcode, start + 3, 1, DNS_RCODES.get(rcode, str(rcode))
    )
    layer.add("dns.count.answers", "Answers", answers, start + 6, 2)
    offset, asked = 12, ""
    for _ in range(questions):
        begin = offset
        name, offset = read_name(message, offset)
        kind = struct.unpack_from(">H", message, offset)[0]
        offset += 4
        layer.add("dns.qry.name", "Query name", name, start + begin, offset - 4 - begin)
        layer.add(
            "dns.qry.type",
            "Query type",
            kind,
            start + offset - 4,
            2,
            DNS_TYPES.get(kind, str(kind)),
        )
        asked = asked or f"{DNS_TYPES.get(kind, kind)} {name}"
    records, offset = parse_records(message, offset, answers)
    for record in records:
        field_name = {1: "dns.a", 28: "dns.aaaa", 5: "dns.cname", 16: "dns.txt"}.get(
            record.kind, "dns.resp.data"
        )
        layer.add(
            field_name, f"Answer {record.type_name}", record.data, start + record.offset,
            record.length, f"{record.name} → {record.data} (TTL {record.ttl})",
        )  # fmt: skip
    out.protocol = "mDNS" if "Multicast" in title else "DNS"
    if response:
        result = ", ".join(r.data for r in records[:3]) or DNS_RCODES.get(rcode, str(rcode))
        out.info = f"Response {asked} → {result}"[:200]
    else:
        out.info = f"Query {asked}"
    return True


def _dns_udp(out: Decoded, ports: tuple[int, int]) -> bool:
    if not {53, 5353, 5355} & set(ports):
        return False
    title = "Multicast Domain Name System" if 5353 in ports else "Domain Name System"
    return _dns_message(out, out.payload_offset, out.payload, title)


def _dns_tcp(out: Decoded, ports: tuple[int, int]) -> bool:
    payload = out.payload
    if (
        53 not in ports
        or len(payload) < 14
        or struct.unpack(">H", payload[:2])[0] != len(payload) - 2
    ):
        return False
    return _dns_message(out, out.payload_offset + 2, payload[2:], "Domain Name System (TCP)")


def _dhcp(out: Decoded, ports: tuple[int, int]) -> bool:
    data, start = out.payload, out.payload_offset
    if not {67, 68} & set(ports) or data[236:240] != b"\x63\x82\x53\x63":
        return False
    layer = _begin(out, "dhcp", "Dynamic Host Configuration Protocol", start)
    layer.add("dhcp.hw.mac_addr", "Client MAC", mac(data[28:34]), start + 28, 6)
    layer.add(
        "dhcp.ip.your", "Offered address", str(ipaddress.IPv4Address(data[16:20])), start + 16, 4
    )
    kind, offset = "message", 240
    names = {
        1: "Discover",
        2: "Offer",
        3: "Request",
        4: "Decline",
        5: "ACK",
        6: "NAK",
        7: "Release",
    }
    while offset < len(data) and data[offset] != 255:
        code = data[offset]
        if code == 0:
            offset += 1
            continue
        size = data[offset + 1]
        value, at = data[offset + 2 : offset + 2 + size], start + offset + 2
        if code == 53:
            kind = names.get(value[0], "message")
            layer.add("dhcp.type", "Message type", value[0], at, size, kind)
        elif code == 12:
            layer.add("dhcp.option.hostname", "Host name", printable(value), at, size)
        elif code in (3, 6, 50, 54) and size >= 4:
            label = {3: "Router", 6: "DNS server", 50: "Requested address", 54: "DHCP server"}[code]
            key = {3: "router", 6: "dns", 50: "requested", 54: "server"}[code]
            layer.add(f"dhcp.option.{key}", label, str(ipaddress.IPv4Address(value[:4])), at, 4)
        offset += 2 + size
    out.protocol, out.info = "DHCP", f"DHCP {kind} for {layer.fields[0].value}"
    return True


def _ntp(out: Decoded, ports: tuple[int, int]) -> bool:
    data, start = out.payload, out.payload_offset
    if 123 not in ports or len(data) < 48:
        return False
    layer = _begin(out, "ntp", "Network Time Protocol", start)
    mode = data[0] & 7
    label = {3: "client", 4: "server", 5: "broadcast"}.get(mode, str(mode))
    layer.add("ntp.mode", "Mode", mode, start, 1, label)
    layer.add("ntp.stratum", "Stratum", data[1], start + 1, 1)
    out.protocol, out.info = "NTP", f"NTP {label}, stratum {data[1]}"
    return True


def _quic(out: Decoded, ports: tuple[int, int]) -> bool:
    data, start = out.payload, out.payload_offset
    if 443 not in ports or len(data) < 7 or data[0] & 0xC0 != 0xC0:
        return False
    version = struct.unpack_from(">I", data, 1)[0]
    if version not in (0, 1, 0x6B3343CF):
        return False
    layer = _begin(out, "quic", "QUIC (long header)", start)
    layer.add("quic.version", "Version", version, start + 1, 4, f"0x{version:08x}")
    out.protocol, out.info = "QUIC", f"Long header, version 0x{version:08x}"
    return True


def _http(out: Decoded, _ports: tuple[int, int]) -> bool:
    data, start = out.payload, out.payload_offset
    request = data.startswith(HTTP_METHODS)
    if not request and not data.startswith(b"HTTP/1."):
        return False
    head, separator, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    layer = _begin(out, "http", "Hypertext Transfer Protocol", start)
    layer.length = len(head) + len(separator)
    first = printable(lines[0], 400)
    if request:
        method, _, rest = first.partition(" ")
        layer.add("http.request.method", "Method", method, start, len(method))
        layer.add(
            "http.request.uri",
            "URI",
            rest.rsplit(" HTTP/", 1)[0],
            start + len(method) + 1,
            len(rest),
        )
    else:
        parts = first.split(" ", 2)
        layer.add("http.response.code", "Status", int(parts[1]), start + 9, 3, " ".join(parts[1:]))
    offset = start + len(lines[0]) + 2
    for line in lines[1:80]:
        key, _, value = line.partition(b":")
        name = printable(key, 60).strip().lower()
        layer.add(
            f"http.{re.sub(r'[^a-z0-9]', '_', name.lower())}",
            printable(key, 60),
            printable(value.strip(), 1000),
            offset,
            len(line),
        )
        offset += len(line) + 2
    if body:
        layer.add(
            "http.file_data",
            "Body",
            printable(body, 2000),
            offset,
            len(body),
            f"{len(body)} bytes in this segment",
        )
    out.protocol, out.info = "HTTP", first
    return True


def _tls(out: Decoded, _ports: tuple[int, int]) -> bool:
    data, start = out.payload, out.payload_offset
    kind, version, length = struct.unpack_from(">BHH", data)
    if kind not in TLS_RECORDS or version not in TLS_VERSIONS or length > 16_640:
        return False
    layer = _begin(out, "tls", "Transport Layer Security", start)
    layer.add("tls.record.content_type", "Record type", kind, start, 1, TLS_RECORDS[kind])
    layer.add("tls.record.version", "Record version", version, start + 1, 2, TLS_VERSIONS[version])
    layer.add("tls.record.length", "Record length", length, start + 3, 2)
    out.protocol, out.info = "TLS", TLS_RECORDS[kind]
    if kind == 21 and length == 2:
        layer.add("tls.alert", "Alert description", data[6], start + 6, 1)
        out.info = f"Alert ({data[6]})"
    if kind != 22 or data[5] not in TLS_HANDSHAKES:
        return True
    shake = data[5]
    layer.add("tls.handshake.type", "Handshake type", shake, start + 5, 1, TLS_HANDSHAKES[shake])
    out.info = TLS_HANDSHAKES[shake]
    if shake in (1, 2):
        try:
            _tls_hello(layer, out, data, start, shake == 1)
        except (struct.error, IndexError):
            layer.add("tls.incomplete", "Note", "Hello continues in the next segment", start + 5, 0)
    return True


def _tls_hello(layer: Layer, out: Decoded, data: bytes, start: int, client: bool) -> None:
    version = struct.unpack_from(">H", data, 9)[0]
    offset = 43
    offset += 1 + data[offset]  # session id
    if client:
        size = struct.unpack_from(">H", data, offset)[0]
        layer.add(
            "tls.handshake.ciphers", "Cipher suites offered", size // 2, start + offset + 2, size
        )
        offset += 2 + size
        offset += 1 + data[offset]  # compression methods
    else:
        suite = struct.unpack_from(">H", data, offset)[0]
        layer.add(
            "tls.handshake.ciphersuite", "Cipher suite", suite, start + offset, 2, f"0x{suite:04x}"
        )
        offset += 3
    end = (
        offset + 2 + struct.unpack_from(">H", data, offset)[0]
        if offset + 2 <= len(data)
        else offset
    )
    offset += 2
    while offset + 4 <= end:
        code, size = struct.unpack_from(">HH", data, offset)
        at = offset + 4
        if at + size > len(data):
            raise IndexError
        if code == 0 and client and size > 5:
            length = struct.unpack_from(">H", data, at + 3)[0]
            name = printable(data[at + 5 : at + 5 + length], 255)
            layer.add(
                "tls.handshake.extensions_server_name",
                "Server name (SNI)",
                name,
                start + at + 5,
                length,
            )
            out.info += f" (SNI={name})"
        elif code == 43:
            if client:
                offered = [
                    struct.unpack_from(">H", data, i)[0] for i in range(at + 1, at + size - 1, 2)
                ]
                version = max((v for v in offered if v in TLS_VERSIONS), default=version)
            else:
                version = struct.unpack_from(">H", data, at)[0]
        offset = at + size
    label = "Highest version offered" if client else "Negotiated version"
    layer.add(
        "tls.handshake.version",
        label,
        version,
        start + 9,
        2,
        TLS_VERSIONS.get(version, hex(version)),
    )


def _ssh(out: Decoded, _ports: tuple[int, int]) -> bool:
    if not out.payload.startswith(b"SSH-"):
        return False
    line = printable(out.payload.split(b"\n", 1)[0].rstrip(b"\r"), 255)
    layer = _begin(out, "ssh", "SSH Protocol", out.payload_offset)
    layer.add("ssh.protocol", "Identification", line, out.payload_offset, len(line))
    out.protocol, out.info = "SSH", line
    return True


def _line_protocol(
    name: str, title: str, ports: set[int]
) -> Callable[[Decoded, tuple[int, int]], bool]:
    """Parser for command/reply text protocols (FTP, SMTP, POP3, IMAP)."""

    def parse(out: Decoded, seen: tuple[int, int]) -> bool:
        data, start = out.payload, out.payload_offset
        first = data.split(b"\r\n", 1)[0]
        if not ports & set(seen) or not first or any(b < 32 and b != 9 for b in first):
            return False
        layer = _begin(out, name, title, start)
        text = printable(first, 400)
        command, _, argument = text.partition(" ")
        if seen[0] in ports:
            layer.add(f"{name}.response", "Response", text, start, len(first))
            if command[:3].isdigit():
                layer.add(f"{name}.response.code", "Code", int(command[:3]), start, 3)
        else:
            layer.add(f"{name}.request.command", "Command", command.upper(), start, len(command))
            layer.add(
                f"{name}.request.arg", "Argument", argument, start + len(command) + 1, len(argument)
            )
        out.protocol, out.info = name.upper(), text
        return True

    return parse


def _telnet(out: Decoded, ports: tuple[int, int]) -> bool:
    if 23 not in ports:
        return False
    layer = _begin(out, "telnet", "Telnet", out.payload_offset)
    text = printable(out.payload, 200)
    layer.add("telnet.data", "Data", text, out.payload_offset, out.payload_length)
    out.protocol, out.info = "Telnet", text
    return True


_TCP_PARSERS: tuple[Callable[[Decoded, tuple[int, int]], bool], ...] = (
    _http,
    _ssh,
    _tls,
    _dns_tcp,
    _line_protocol("ftp", "File Transfer Protocol", {21}),
    _line_protocol("smtp", "Simple Mail Transfer Protocol", {25, 587}),
    _line_protocol("pop", "Post Office Protocol", {110}),
    _line_protocol("imap", "Internet Message Access Protocol", {143}),
    _telnet,
)
_UDP_PARSERS = (_dns_udp, _dhcp, _ntp, _quic)


def _link(out: Decoded) -> None:
    data, kind = out.packet.data, out.packet.linktype
    if kind == 1:
        _ethernet(out, 0)
    elif kind in (0, 108):  # BSD loopback: address family in host (or network) byte order
        family = int.from_bytes(data[:4], "little" if data[0] else "big")
        layer = _begin(out, "null", "BSD loopback", 0)
        layer.length = 4
        layer.add("null.family", "Address family", family, 0, 4)
        _network(out, 0x0800 if family == 2 else 0x86DD, 4)
    elif kind in (12, 14, 101, 228, 229):  # raw IP
        _network(out, 0x86DD if data[0] >> 4 == 6 else 0x0800, 0)
    elif kind in (113, 276):  # Linux cooked capture v1/v2
        size, at = (16, 14) if kind == 113 else (20, 0)
        layer = _begin(out, "sll", "Linux cooked capture", 0)
        layer.length = size
        _network(out, struct.unpack_from(">H", data, at)[0], size)
    else:
        out.protocol, out.info = f"Link type {kind}", "Unsupported link type"


def dissect(packet: Packet) -> Decoded:
    """Decode one packet. Never raises on malformed input."""
    out = Decoded(packet)
    try:
        _link(out)
    except (struct.error, IndexError, ValueError):
        if out.layers:
            out.layers[-1].malformed = True
        out.info = f"[Malformed or truncated {out.layers[-1].title if out.layers else 'frame'}] {out.info}".strip()
    size = len(packet.data)
    for item in out.layers:  # length fields in the packet may claim more than was captured
        item.offset = min(item.offset, size)
        item.length = max(0, min(item.length, size - item.offset))
    used = out.payload_offset + out.payload_length if out.payload_length else 0
    if used and out.layers and out.layers[-1].name in ("tcp", "udp"):
        layer = Layer("data", "Data", out.payload_offset, out.payload_length)
        layer.add(
            "data.data",
            "Payload",
            out.payload.hex(),
            out.payload_offset,
            out.payload_length,
            printable(out.payload),
        )
        out.layers.append(layer)
    return out


def basic_credentials(value: str) -> str | None:
    """User name from an HTTP Basic header value. The password is never returned."""
    scheme, _, blob = value.partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        return base64.b64decode(blob, validate=True).decode("utf-8", "replace").split(":", 1)[0]
    except ValueError:
        return None
