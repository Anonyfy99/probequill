"""Conversations, statistics, stream reassembly and suspicious-activity detection.

Detections are split by how strong the evidence is:

* ``verified``   — the packets themselves prove the statement (a password was sent in cleartext).
* ``hypothesis`` — the pattern is consistent with the activity but has innocent explanations.

Every observation lists the packet numbers behind it. Secrets are never copied into results.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from itertools import pairwise

from probequill.packets.dissect import Decoded, basic_credentials

SCAN_PORTS = 15
SWEEP_HOSTS = 15
SCAN_WINDOW = 60.0
BRUTE_ATTEMPTS = 6
TUNNEL_QUERIES = 20
BEACON_MIN = 8


@dataclass
class Conversation:
    protocol: str
    a: str
    a_port: int | None
    b: str
    b_port: int | None
    packets_ab: int = 0
    packets_ba: int = 0
    bytes_ab: int = 0
    bytes_ba: int = 0
    start: float = 0.0
    end: float = 0.0
    application: str = ""
    first_packet: int = 0

    @property
    def packets(self) -> int:
        return self.packets_ab + self.packets_ba

    @property
    def bytes(self) -> int:
        return self.bytes_ab + self.bytes_ba

    @property
    def duration(self) -> float:
        return max(0.0, self.end - self.start)


@dataclass(frozen=True)
class Observation:
    rule_id: str
    title: str
    certainty: str  # verified | hypothesis
    severity: str
    source: str
    destination: str
    evidence: str
    explanation: str
    next_step: str
    packets: tuple[int, ...] = ()


@dataclass
class TrafficReport:
    packets: int = 0
    bytes: int = 0
    start: float = 0.0
    end: float = 0.0
    malformed: int = 0
    protocols: Counter[str] = field(default_factory=Counter)
    endpoints: dict[str, list[int]] = field(default_factory=dict)  # address -> [packets, bytes]
    conversations: list[Conversation] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(0.0, self.end - self.start)


def _is_ip(packet: Decoded) -> bool:
    return packet.layer("ip") is not None or packet.layer("ipv6") is not None


def conversations(packets: Iterable[Decoded]) -> list[Conversation]:
    """Group packets by unordered endpoint pair. Side A is whoever sent the first packet."""
    table: dict[tuple[object, ...], Conversation] = {}
    for p in packets:
        if not p.source or not p.destination:
            continue
        transport = next((n for n in ("tcp", "udp") if p.layer(n)), p.protocol.lower())
        one, two = (p.source, p.sport), (p.destination, p.dport)
        key = (transport, *sorted((one, two), key=str))
        item = table.get(key)
        if item is None:
            item = Conversation(
                transport, *one, *two, start=p.packet.timestamp, first_packet=p.packet.number
            )
            table[key] = item
        if one == (item.a, item.a_port):
            item.packets_ab += 1
            item.bytes_ab += p.packet.original_length
        else:
            item.packets_ba += 1
            item.bytes_ba += p.packet.original_length
        item.start = min(item.start, p.packet.timestamp)
        item.end = max(item.end, p.packet.timestamp)
        if not item.application and p.protocol not in ("TCP", "UDP"):
            item.application = p.protocol
    return sorted(table.values(), key=lambda c: c.bytes, reverse=True)


def follow_stream(
    packets: Iterable[Decoded], seed: Decoded, limit: int = 2_000_000
) -> list[tuple[bool, bytes]]:
    """Reassemble the TCP (or UDP) conversation containing ``seed``.

    Returns ``(from_client, data)`` chunks. TCP data is ordered by sequence number per direction
    and retransmissions are dropped; gaps from lost packets are marked in the output.
    """
    if seed.sport is None:
        return []
    ends = {(seed.source, seed.sport), (seed.destination, seed.dport)}
    client: tuple[str, int | None] | None = None
    expected: dict[tuple[str, int | None], int] = {}
    held: dict[tuple[str, int | None], dict[int, bytes]] = defaultdict(dict)
    chunks: list[tuple[bool, bytes]] = []
    size = 0

    def emit(side: tuple[str, int | None], data: bytes) -> None:
        nonlocal size
        data = data[: max(0, limit - size)]
        size += len(data)
        if not data:
            return
        mine = side == client
        if chunks and chunks[-1][0] == mine:
            chunks[-1] = (mine, chunks[-1][1] + data)
        else:
            chunks.append((mine, data))

    def drain(side: tuple[str, int | None], skip_gaps: bool = False) -> None:
        queue = held[side]
        while queue:
            position = min(queue, key=lambda s: (s - expected[side] + 2**31) % 2**32)
            ahead = (position - expected[side] + 2**31) % 2**32 - 2**31
            if ahead > 0:
                if not skip_gaps:
                    return
                emit(side, f"\n[{ahead} bytes not captured]\n".encode())
                expected[side] = position
                ahead = 0
            fresh = queue.pop(position)[-ahead:]  # drop bytes already delivered (retransmission)
            emit(side, fresh)
            expected[side] = (expected[side] + len(fresh)) % 2**32

    for p in packets:
        side = (p.source, p.sport)
        if {side, (p.destination, p.dport)} != ends:
            continue
        tcp = p.layer("tcp")
        if client is None:
            opened_by_peer = (
                tcp is not None and tcp.get("tcp.flags.syn") and tcp.get("tcp.flags.ack")
            )
            client = (p.destination, p.dport) if opened_by_peer else side
        if tcp is None:
            emit(side, p.payload)
            continue
        sequence = int(tcp.get("tcp.seq"))
        if tcp.get("tcp.flags.syn"):
            expected[side] = (sequence + 1) % 2**32
            continue
        expected.setdefault(side, sequence)
        if p.payload_length:
            held[side].setdefault(sequence, p.payload)
            drain(side)
    for side in list(held):
        drain(side, skip_gaps=True)
    return chunks


# -- detections --------------------------------------------------------------------------------


def _syn_only(p: Decoded) -> bool:
    tcp = p.layer("tcp")
    return bool(tcp and tcp.get("tcp.flags.syn") and not tcp.get("tcp.flags.ack"))


def _densest(times: list[tuple[float, object, int]]) -> tuple[int, list[int]]:
    """Largest number of distinct items inside any SCAN_WINDOW, with packet numbers."""
    times.sort(key=lambda t: t[0])
    counts: Counter[object] = Counter()
    left, best, span = 0, 0, (0, 0)
    for right, (stamp, item, _) in enumerate(times):
        counts[item] += 1
        while stamp - times[left][0] > SCAN_WINDOW:
            counts[times[left][1]] -= 1
            if not counts[times[left][1]]:
                del counts[times[left][1]]
            left += 1
        if len(counts) > best:
            best, span = len(counts), (left, right + 1)
    return best, [n for _, _, n in times[span[0] : span[1]]]


def _scans(packets: Sequence[Decoded]) -> list[Observation]:
    by_pair: dict[tuple[str, str], list[tuple[float, object, int]]] = defaultdict(list)
    by_port: dict[tuple[str, int], list[tuple[float, object, int]]] = defaultdict(list)
    for p in packets:
        if _syn_only(p) and p.dport is not None:
            by_pair[p.source, p.destination].append((p.packet.timestamp, p.dport, p.packet.number))
            by_port[p.source, p.dport].append((p.packet.timestamp, p.destination, p.packet.number))
    out = []
    for (source, target), times in by_pair.items():
        count, numbers = _densest(times)
        if count >= SCAN_PORTS:
            out.append(
                Observation(
                    "PQ-NET-001", "TCP port scan pattern", "hypothesis", "medium", source, target,
                    f"{count} distinct destination ports received a SYN within {SCAN_WINDOW:.0f} s",
                    "One source opening connections to many ports on one host is how port scanners "
                    "behave. Monitoring tools and load balancers can look similar.",
                    f"Confirm whether {source} is an authorized scanner. Filter: "
                    f"ip.src == {source} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
                    tuple(numbers[:200]),
                )
            )  # fmt: skip
    for (source, port), times in by_port.items():
        count, numbers = _densest(times)
        if count >= SWEEP_HOSTS:
            out.append(
                Observation(
                    "PQ-NET-002", "Host sweep pattern", "hypothesis", "medium", source, f"port {port}",
                    f"{count} distinct hosts received a SYN on port {port} within {SCAN_WINDOW:.0f} s",
                    "Contacting the same port on many hosts is typical of discovery sweeps and worms.",
                    f"Check what runs on {source} and whether the sweep was scheduled.",
                    tuple(numbers[:200]),
                )
            )  # fmt: skip
    return out


def _cleartext(packets: Sequence[Decoded]) -> list[Observation]:
    out, seen = [], set()
    for p in packets:
        found: tuple[str, str] | None = None
        for name in ("ftp", "pop"):
            layer = p.layer(name)
            if layer and layer.get(f"{name}.request.command") == "PASS":
                found = (name.upper(), "PASS command with a password (value withheld)")
        http = p.layer("http")
        if http:
            user = basic_credentials(str(http.get("http.authorization") or ""))
            if user is not None:
                found = (
                    "HTTP Basic",
                    f"Authorization header for user {user!r} (password withheld)",
                )
        smtp = p.layer("smtp")
        if smtp and str(smtp.get("smtp.request.arg") or "").upper().startswith(
            ("PLAIN ", "LOGIN ")
        ):
            found = ("SMTP AUTH", "AUTH command carrying credentials (value withheld)")
        if found and (key := (found[0], p.source, p.destination)) not in seen:
            seen.add(key)
            out.append(
                Observation(
                    "PQ-NET-010", f"Credentials sent in cleartext ({found[0]})", "verified", "high",
                    p.source, p.destination, f"Packet {p.packet.number}: {found[1]}",
                    "Anyone on the network path can read these credentials from the capture.",
                    "Treat the credentials as exposed: change them, then move the service to an "
                    "encrypted protocol (SFTP, HTTPS, or STARTTLS).",
                    (p.packet.number,),
                )
            )  # fmt: skip
    return out


def _arp_conflicts(packets: Sequence[Decoded]) -> list[Observation]:
    owners: dict[str, dict[str, int]] = defaultdict(dict)
    for p in packets:
        arp = p.layer("arp")
        if arp and arp.get("arp.src.ip") not in (None, "0.0.0.0"):  # noqa: S104 - ARP probe, not a bind
            owners[arp.get("arp.src.ip")].setdefault(arp.get("arp.src.hw"), p.packet.number)
    return [
        Observation(
            "PQ-NET-020", "One IP address claimed by several MAC addresses", "hypothesis", "high",
            ip, "local segment",
            "; ".join(f"{hw} (first in packet {number})" for hw, number in claims.items()),
            "Conflicting ARP claims are the signature of ARP spoofing. A replaced device, failover "
            "pair (VRRP/HSRP) or duplicate static address also causes them.",
            f"Compare each MAC with the switch port and the real device that owns {ip}.",
            tuple(claims.values()),
        )
        for ip, claims in owners.items()
        if len(claims) > 1
    ]  # fmt: skip


def entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def _dns_tunnel(packets: Sequence[Decoded]) -> list[Observation]:
    groups: dict[tuple[str, str], dict[str, int]] = defaultdict(dict)
    for p in packets:
        dns = p.layer("dns")
        if not dns or dns.get("dns.flags.response"):
            continue
        labels = str(dns.get("dns.qry.name") or "").lower().split(".")
        if len(labels) >= 3 and labels[-1] not in ("arpa", "local"):
            groups[p.source, ".".join(labels[-2:])].setdefault(
                ".".join(labels[:-2]), p.packet.number
            )
    out = []
    for (source, domain), names in groups.items():
        if len(names) < TUNNEL_QUERIES:
            continue
        length = statistics.mean(map(len, names))
        randomness = statistics.mean(map(entropy, names))
        if length >= 25 and randomness >= 3.2:
            out.append(
                Observation(
                    "PQ-NET-030", "DNS tunnelling pattern", "hypothesis", "high", source, domain,
                    f"{len(names)} unique subdomains, mean length {length:.0f}, "
                    f"mean entropy {randomness:.1f} bits/char",
                    "Long, random-looking, never-repeated subdomains can carry data inside DNS "
                    "queries. Some CDNs, antivirus and telemetry services also do this.",
                    f"Identify the process on {source} that queries {domain} and check who runs "
                    "the domain.",
                    tuple(names.values())[:200],
                )
            )  # fmt: skip
    return out


def _login_failures(packets: Sequence[Decoded]) -> list[Observation]:
    failures: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for p in packets:
        ftp, http = p.layer("ftp"), p.layer("http")
        if ftp and ftp.get("ftp.response.code") == 530:
            failures[p.destination, p.source, "FTP 530 login failures"].append(p.packet.number)
        elif http and http.get("http.response.code") == 401:
            failures[p.destination, p.source, "HTTP 401 responses"].append(p.packet.number)
    return [
        Observation(
            "PQ-NET-040", "Repeated authentication failures", "hypothesis", "medium", client, server,
            f"{len(numbers)} {kind}",
            "Many rejected logins suggest password guessing. A client with an outdated saved "
            "password produces the same traffic.",
            f"Review the authentication log on {server} and check for a later success from {client}.",
            tuple(numbers[:200]),
        )
        for (client, server, kind), numbers in failures.items()
        if len(numbers) >= BRUTE_ATTEMPTS
    ]  # fmt: skip


def _beacons(packets: Sequence[Decoded]) -> list[Observation]:
    starts: dict[tuple[str, str, int], list[tuple[float, int]]] = defaultdict(list)
    for p in packets:
        if _syn_only(p) and p.dport is not None:
            starts[p.source, p.destination, p.dport].append((p.packet.timestamp, p.packet.number))
    out = []
    for (source, target, port), times in starts.items():
        if len(times) < BEACON_MIN:
            continue
        gaps = [b[0] - a[0] for a, b in pairwise(times)]
        mean = statistics.mean(gaps)
        if mean >= 5 and statistics.pstdev(gaps) / mean <= 0.15:
            out.append(
                Observation(
                    "PQ-NET-050", "Regular connection interval (beaconing)", "hypothesis", "medium",
                    source, f"{target}:{port}",
                    f"{len(times)} connections, one every {mean:.1f} s "
                    f"(variation {statistics.pstdev(gaps) / mean:.0%})",
                    "Malware often checks in on a timer. So do update checks, monitoring agents "
                    "and chat clients.",
                    f"Find the process on {source} that owns these connections and look up {target}.",
                    tuple(n for _, n in times[:200]),
                )
            )  # fmt: skip
    return out


_DETECTORS = (_cleartext, _arp_conflicts, _scans, _dns_tunnel, _login_failures, _beacons)
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def detect(packets: Sequence[Decoded]) -> list[Observation]:
    """Run every detector. Strongest severity first, verified before hypothesis."""
    found = [item for detector in _DETECTORS for item in detector(packets)]
    return sorted(
        found, key=lambda o: (_ORDER.get(o.severity, 9), o.certainty != "verified", o.rule_id)
    )


def analyze(packets: Sequence[Decoded]) -> TrafficReport:
    """Full statistics and detections for a capture."""
    report = TrafficReport(packets=len(packets))
    if not packets:
        return report
    stamps = [p.packet.timestamp for p in packets]
    report.start, report.end = min(stamps), max(stamps)
    for p in packets:
        size = p.packet.original_length
        report.bytes += size
        report.malformed += p.malformed
        report.protocols[p.protocol] += 1
        for address in {p.source, p.destination} - {""}:
            entry = report.endpoints.setdefault(address, [0, 0])
            entry[0] += 1
            entry[1] += size
    report.conversations = conversations(packets)
    report.observations = detect(packets)
    return report
