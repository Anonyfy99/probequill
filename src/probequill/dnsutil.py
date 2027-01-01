"""Minimal DNS wire-format helpers (queries and TXT answer parsing) used by UDP/TCP probes."""

from __future__ import annotations

import os
import struct


def build_query(qname: str = "", qtype: int = 2, qclass: int = 1) -> tuple[int, bytes]:
    """Build a DNS query packet. Default is the root zone NS record. Returns (id, packet)."""
    query_id = int.from_bytes(os.urandom(2), "big")
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # RD set, one question
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in qname.split(".") if part
    )
    return query_id, header + labels + b"\x00" + struct.pack(">HH", qtype, qclass)


def _skip_name(data: bytes, offset: int) -> int:
    """Return the offset just past a (possibly compressed) domain name."""
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("Truncated DNS name")


def parse_txt_answer(message: bytes) -> str | None:
    """Return the first TXT string from the first answer record, or None. Bounds-checked."""
    try:
        if len(message) < 12:
            return None
        qdcount, ancount = struct.unpack(">HH", message[4:8])
        offset = 12
        for _ in range(qdcount):
            offset = _skip_name(message, offset) + 4
        if ancount == 0:
            return None
        offset = _skip_name(message, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", message[offset : offset + 10])
        offset += 10
        if rtype != 16 or offset + rdlength > len(message) or rdlength == 0:
            return None
        text_length = message[offset]
        text = message[offset + 1 : offset + 1 + min(text_length, rdlength - 1)]
        return text.decode("utf-8", errors="replace")[:120]
    except (ValueError, struct.error, IndexError):
        return None
