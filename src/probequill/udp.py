"""Cautious UDP probing with protocol-validated payloads.

Why UDP is harder than TCP: UDP has no handshake. An open UDP port answers only if the
application understands the datagram; a closed port *may* trigger an ICMP "port unreachable",
which operating systems rate-limit and firewalls often drop. Therefore:

* a valid application reply  -> ``open`` (confirmed when the reply parses as the protocol),
* ICMP port unreachable      -> ``closed`` (surfaced by the OS as ECONNREFUSED on a connected
  socket),
* silence                    -> ``open|filtered`` — we cannot tell which, and we never say open.

Only harmless, read-only payloads are sent: a DNS query for the root zone's NS record, an NTP
client request, and an empty datagram for every other port. No SNMP community strings are sent,
because guessing community strings is credential guessing.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from probequill.dnsutil import build_query
from probequill.errors import ScanCancelled, UsageError
from probequill.models import Endpoint, UDPResult
from probequill.net import ScanContext, classify_error, default_context, open_udp

MAX_UDP_PORTS = 128
DEFAULT_UDP_PORTS = (53, 123)


def dns_query(qname: str = "", qtype: int = 2, qclass: int = 1) -> tuple[int, bytes]:
    """Build a DNS query (default: root zone NS). Kept for v0.2 compatibility."""
    return build_query(qname, qtype, qclass)


def parse_dns_response(data: bytes, query_id: int) -> str | None:
    """Return evidence text if ``data`` is a DNS response to ``query_id``, else None."""
    if len(data) < 12:
        return None
    rid, flags, _qd, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != query_id or not flags & 0x8000:  # QR bit must be set (response)
        return None
    rcode = flags & 0x000F
    names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
    return f"DNS response id matched, rcode={names.get(rcode, rcode)}, answers={ancount}"


def ntp_request() -> bytes:
    return b"\x23" + bytes(47)  # LI=0, VN=4, Mode=3 (client)


def parse_ntp_response(data: bytes) -> str | None:
    if len(data) < 48:
        return None
    mode = data[0] & 0x07
    version = (data[0] >> 3) & 0x07
    stratum = data[1]
    if mode != 4:  # server
        return None
    return f"NTP server reply (version {version}, stratum {stratum})"


@dataclass(frozen=True)
class UDPProbe:
    name: str
    service: str | None
    build: Callable[[], tuple[bytes, Callable[[bytes], str | None]]]


def _dns_probe() -> tuple[bytes, Callable[[bytes], str | None]]:
    query_id, packet = dns_query()
    return packet, lambda data: parse_dns_response(data, query_id)


def _ntp_probe() -> tuple[bytes, Callable[[bytes], str | None]]:
    return ntp_request(), parse_ntp_response


def _generic_probe() -> tuple[bytes, Callable[[bytes], str | None]]:
    return b"", lambda data: None


UDP_PROBES: dict[int, UDPProbe] = {
    53: UDPProbe("dns-root-ns", "dns", _dns_probe),
    5353: UDPProbe("dns-root-ns", "mdns", _dns_probe),
    123: UDPProbe("ntp-client", "ntp", _ntp_probe),
}
GENERIC_PROBE = UDPProbe("empty-datagram", None, _generic_probe)


# v0.2 compatibility
def _payload(port: int) -> bytes:
    return UDP_PROBES.get(port, GENERIC_PROBE).build()[0]


ALL_PROBES = (UDP_PROBES[53], UDP_PROBES[123], GENERIC_PROBE)


def probe_udp_one(
    endpoint: Endpoint,
    port: int,
    *,
    timeout: float = 1.0,
    ctx: ScanContext | None = None,
    all_probes: bool = False,
) -> UDPResult:
    """Probe one UDP port.

    By default the payload is chosen by port number (DNS on 53, NTP on 123, else empty).
    With ``all_probes`` every known payload is tried in turn, which finds DNS/NTP services on
    non-standard ports at the cost of extra datagrams.
    """
    if not 1 <= port <= 65535 or not 0 < timeout <= 30:
        raise UsageError("Invalid UDP port or timeout")
    if not all_probes:
        return _probe_with(
            endpoint,
            port,
            UDP_PROBES.get(port, GENERIC_PROBE),
            timeout,
            ctx or default_context(timeout),
        )
    context = ctx or default_context(timeout)
    ordered = [UDP_PROBES[port]] if port in UDP_PROBES else []
    ordered += [p for p in ALL_PROBES if p not in ordered]
    result: UDPResult | None = None
    for probe in ordered:
        result = _probe_with(endpoint, port, probe, timeout, context)
        if result.state != "open|filtered":
            return result
    assert result is not None
    return result


def _probe_with(
    endpoint: Endpoint, port: int, probe: UDPProbe, timeout: float, context: ScanContext
) -> UDPResult:
    attempts = context.retries + 1
    for _attempt in range(attempts):
        payload, validate = probe.build()
        context.count("udp_probes")
        try:
            with open_udp(endpoint, port, context) as sock:
                sock.settimeout(timeout)
                sock.send(payload)
                data = sock.recv(context.max_response_bytes)
        except (TimeoutError, OSError) as exc:
            outcome = classify_error(exc)
            # Windows reports ICMP port unreachable on a connected UDP socket as a reset.
            if outcome.state == "closed" or isinstance(exc, ConnectionResetError):
                return UDPResult(
                    port, "closed", "ICMP port unreachable (connection refused)", probe=probe.name
                )
            if outcome.timed_out:
                continue  # retry on silence; ICMP and replies can be dropped
            return UDPResult(port, "unknown", outcome.reason, probe=probe.name)
        evidence = validate(data)
        if evidence:
            return UDPResult(
                port,
                "open",
                "Valid protocol response received",
                len(data),
                probe=probe.name,
                service=probe.service,
                evidence=evidence,
            )
        # Any datagram is real evidence that something listens, even if we cannot parse it.
        return UDPResult(
            port,
            "open",
            "UDP response received (protocol not validated)",
            len(data),
            probe=probe.name,
            evidence=data[:48].hex() if data else "zero-length datagram",
        )
    return UDPResult(
        port,
        "open|filtered",
        f"No UDP response to {attempts} probe(s); open and filtered look identical",
        probe=probe.name,
    )


def scan_udp(
    endpoint: Endpoint,
    ports: list[int],
    *,
    timeout: float = 1.0,
    workers: int = 4,
    ctx: ScanContext | None = None,
    all_probes: bool = False,
) -> list[UDPResult]:
    unique = sorted(set(ports))
    if not unique or len(unique) > MAX_UDP_PORTS or any(not 1 <= p <= 65535 for p in unique):
        raise UsageError(f"Choose 1-{MAX_UDP_PORTS} UDP ports")
    if not 1 <= workers <= 8:
        raise UsageError("UDP workers must be 1-8")
    context = ctx or default_context(timeout)

    def task(port: int) -> UDPResult | None:
        try:
            return probe_udp_one(
                endpoint, port, timeout=timeout, ctx=context, all_probes=all_probes
            )
        except ScanCancelled:
            return None

    with ThreadPoolExecutor(
        max_workers=min(workers, len(unique)), thread_name_prefix="pq-udp"
    ) as pool:
        try:
            results = [r for r in pool.map(task, unique) if r is not None]
        except KeyboardInterrupt:
            context.cancel.set()
            raise
    return sorted(results, key=lambda item: item.port)
