"""Read and write capture files (pcap and pcapng) with strict bounds checks.

Capture files are untrusted input. Every length is checked against :data:`MAX_PACKET` before
memory is allocated, and a truncated tail ends iteration cleanly, with a note, instead of failing.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from probequill.errors import ReportError

MAX_PACKET = 262_144
MAX_BLOCK = 16_777_216
LINK_NULL, LINK_ETHERNET, LINK_RAW = 0, 1, 101

_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class CaptureError(ReportError):
    """The file is not a supported capture or is structurally invalid."""


@dataclass(frozen=True, slots=True)
class Packet:
    number: int  # 1-based, like other analyzers
    timestamp: float
    linktype: int
    data: bytes
    original_length: int


@dataclass
class CaptureNotes:
    """Problems met while reading. Shown to the user rather than hidden."""

    messages: list[str] = field(default_factory=list)


class PcapTail:
    """Incremental classic-pcap parser. Feed it bytes as a capture file grows."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._format: tuple[str, int] | None = None
        self._linktype = LINK_ETHERNET
        self.count = 0

    @property
    def pending(self) -> int:
        return len(self._buffer)

    def feed(self, data: bytes) -> list[Packet]:
        self._buffer += data
        offset = 0
        if self._format is None:
            if len(self._buffer) < 24:
                return []
            found = _MAGIC.get(bytes(self._buffer[:4]))
            if found is None:
                raise CaptureError("Not a pcap stream")
            self._format = found
            self._linktype = struct.unpack_from(found[0] + "I", self._buffer, 20)[0] & 0xFFFF
            offset = 24
        endian, resolution = self._format
        header = struct.Struct(endian + "IIII")
        packets: list[Packet] = []
        while len(self._buffer) - offset >= 16:
            seconds, fraction, captured, original = header.unpack_from(self._buffer, offset)
            if captured > MAX_PACKET:
                raise CaptureError(f"Packet {self.count + 1} claims {captured} bytes")
            if len(self._buffer) - offset - 16 < captured:
                break
            self.count += 1
            body = bytes(self._buffer[offset + 16 : offset + 16 + captured])
            packets.append(
                Packet(self.count, seconds + fraction / resolution, self._linktype, body, original)
            )
            offset += 16 + captured
        del self._buffer[:offset]
        return packets


def _read_pcap(handle: BinaryIO, notes: CaptureNotes) -> Iterator[Packet]:
    tail = PcapTail()
    while chunk := handle.read(1 << 20):
        yield from tail.feed(chunk)
    if tail.pending:
        notes.messages.append(f"File ends inside a packet; {tail.pending} trailing bytes ignored.")


def _options(body: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset + 4 <= len(body):
        code, length = struct.unpack_from(endian + "HH", body, offset)
        if code == 0:
            return
        yield code, body[offset + 4 : offset + 4 + length]
        offset += 4 + length + (-length % 4)


def _resolution(options: bytes, endian: str) -> float:
    for code, value in _options(options, endian):
        if code == 9 and value:  # if_tsresol
            exponent = value[0] & 0x7F
            return float(2**exponent if value[0] & 0x80 else 10**exponent)
    return 1e6


def _read_pcapng(handle: BinaryIO, notes: CaptureNotes) -> Iterator[Packet]:
    endian = "<"
    interfaces: list[tuple[int, float]] = []
    number = 0
    while len(head := handle.read(8)) == 8:
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            magic = handle.read(4)
            if magic not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise CaptureError("Invalid pcapng byte-order magic")
            endian = "<" if magic[0] == 0x4D else ">"
            interfaces = []
            consumed, kind = 12, 0x0A0D0D0A
        else:
            consumed, kind = 8, struct.unpack(endian + "I", head[:4])[0]
        length = struct.unpack(endian + "I", head[4:])[0]
        if length < consumed + 4 or length % 4 or length > MAX_BLOCK:
            raise CaptureError(f"Invalid pcapng block length {length}")
        body = handle.read(length - consumed)
        if len(body) < length - consumed:
            notes.messages.append("File ends inside a pcapng block; the last block was ignored.")
            return
        body = body[:-4]
        try:
            if kind == 1:  # interface description
                linktype = struct.unpack_from(endian + "H", body)[0]
                interfaces.append((linktype, _resolution(body[8:], endian)))
            elif kind == 6:  # enhanced packet
                index, high, low, captured, original = struct.unpack_from(endian + "5I", body)
                if captured > MAX_PACKET or captured > len(body) - 20:
                    raise CaptureError(f"Packet {number + 1} claims {captured} bytes")
                linktype, resolution = interfaces[index]
                number += 1
                stamp = ((high << 32) | low) / resolution
                yield Packet(number, stamp, linktype, body[20 : 20 + captured], original)
            elif kind == 3:  # simple packet: no timestamp
                original = struct.unpack_from(endian + "I", body)[0]
                number += 1
                yield Packet(number, 0.0, interfaces[0][0], body[4 : 4 + original], original)
        except (struct.error, IndexError) as exc:
            raise CaptureError(f"Malformed pcapng block after packet {number}") from exc


def read_capture(path: Path, notes: CaptureNotes | None = None) -> Iterator[Packet]:
    """Yield packets from a pcap or pcapng file."""
    record = notes if notes is not None else CaptureNotes()
    with path.open("rb") as handle:
        magic = handle.read(4)
        handle.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(handle, record)
        elif magic in _MAGIC:
            yield from _read_pcap(handle, record)
        else:
            raise CaptureError(f"{path.name} is not a pcap or pcapng capture")


def encode_pcap(packets: Iterable[Packet]) -> bytes:
    """Serialize packets as a little-endian microsecond pcap. All must share one link type."""
    items = list(packets)
    linktypes = {p.linktype for p in items} or {LINK_ETHERNET}
    if len(linktypes) > 1:
        raise CaptureError("Classic pcap cannot mix link types; filter to one interface first")
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, MAX_PACKET, linktypes.pop())]
    for packet in items:
        micros = round(packet.timestamp * 1_000_000)
        out.append(
            struct.pack(
                "<IIII",
                micros // 1_000_000,
                micros % 1_000_000,
                len(packet.data),
                packet.original_length,
            )
        )
        out.append(packet.data)
    return b"".join(out)
