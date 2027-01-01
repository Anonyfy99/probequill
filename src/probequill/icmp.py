"""Unprivileged ICMP echo (ping) through the kernel's datagram ICMP socket.

macOS always allows ``SOCK_DGRAM``/``IPPROTO_ICMP``; Linux allows it when
``net.ipv4.ping_group_range`` includes the user. Where it is unavailable the probe returns
``None`` ("not tested") and discovery relies on TCP and the neighbour cache.
"""

from __future__ import annotations

import os
import socket
import struct
import time

from probequill.models import Endpoint
from probequill.net import ScanContext


def checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total: int = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ping(endpoint: Endpoint, ctx: ScanContext, timeout: float) -> float | None:
    """Round-trip time in milliseconds, or ``None`` if there was no reply or no permission."""
    if endpoint.family != socket.AF_INET or ctx.transport is not None:
        return None
    ctx.before_connect(endpoint.address)
    token = os.urandom(8)
    header = struct.pack(">BBHHH", 8, 0, 0, 0, 1)
    packet = struct.pack(">BBHHH", 8, 0, checksum(header + token), 0, 1) + token
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
            started = time.perf_counter()
            deadline = started + timeout
            sock.sendto(packet, (endpoint.address, 0))
            while (left := deadline - time.perf_counter()) > 0:
                sock.settimeout(left)
                data, peer = sock.recvfrom(1024)
                # The random token ties the reply to this request; the type byte is checked after
                # the optional IP header that macOS leaves in front.
                offset = (data[0] & 0x0F) * 4 if data and data[0] >> 4 == 4 else 0
                if peer[0] == endpoint.address and token in data and data[offset] == 0:
                    return round((time.perf_counter() - started) * 1000, 2)
    except (OSError, IndexError):
        return None
    return None
