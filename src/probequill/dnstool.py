"""DNS record lookup and mail/delegation hygiene checks.

Queries go to the resolver the user names (or the system's), through the same scoped connection
layer as scans. Looking up public DNS records does not contact the domain's own hosts.
"""

from __future__ import annotations

import re
import socket
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

from probequill.dnsutil import build_query
from probequill.errors import ResolutionError, UsageError
from probequill.interfaces import _run
from probequill.models import Endpoint
from probequill.net import ScanContext, Transport, open_tcp, open_udp
from probequill.packets.dissect import DNS_RCODES, Record, parse_records, read_name
from probequill.scope import Scope

RECORD_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "SOA": 6, "CAA": 257}
_NAME = re.compile(
    r"(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
)


@dataclass(frozen=True)
class DNSNote:
    severity: str
    title: str
    evidence: str


@dataclass
class DNSReport:
    name: str
    server: str
    records: dict[str, list[Record]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    notes: list[DNSNote] = field(default_factory=list)


def system_resolver() -> str | None:
    """First configured resolver address."""
    if sys.platform == "win32":
        found = re.search(r"DNS Servers[ .]*: ([0-9a-fA-F.:]+)", _run("ipconfig", "/all"))
        return found.group(1) if found else None
    try:
        text = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    found = re.search(r"(?m)^nameserver\s+([0-9a-fA-F.:]+)", text)
    return found.group(1) if found else None


def _exchange(server: Endpoint, name: str, kind: int, ctx: ScanContext, timeout: float) -> bytes:
    ident, packet = build_query(name, kind)
    reply = b""
    for _attempt in range(2):
        try:
            with open_udp(server, 53, ctx) as sock:
                sock.settimeout(timeout)
                sock.send(packet)
                reply = sock.recv(4096)
            break
        except TimeoutError:
            continue
    if len(reply) < 12 or struct.unpack(">H", reply[:2])[0] != ident:
        raise ResolutionError(f"No valid answer from {server.address}")
    if reply[2] & 0x02:  # truncated: repeat over TCP
        with open_tcp(server, 53, ctx, timeout) as sock:
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            data = b""
            while len(data) < 2 or len(data) < 2 + struct.unpack(">H", data[:2])[0]:
                chunk = sock.recv(65_535)
                if not chunk:
                    raise ResolutionError("DNS over TCP ended early")
                data += chunk
            reply = data[2:]
        if struct.unpack(">H", reply[:2])[0] != ident:
            raise ResolutionError("DNS over TCP answered a different query")
    return reply


def lookup(
    server: Endpoint, name: str, record: str, ctx: ScanContext, timeout: float = 2.0
) -> list[Record]:
    """Query one record type. Raises ResolutionError on failure or a non-success reply code."""
    message = _exchange(server, name, RECORD_TYPES[record], ctx, timeout)
    flags, questions, answers = struct.unpack_from(">HHH", message, 2)
    rcode = flags & 0xF
    if rcode:
        raise ResolutionError(DNS_RCODES.get(rcode, f"rcode {rcode}"))
    try:
        offset = 12
        for _ in range(questions):
            offset = read_name(message, offset)[1] + 4
        found, _ = parse_records(message, offset, answers)
    except (ValueError, IndexError, struct.error) as exc:
        raise ResolutionError("Malformed DNS answer") from exc
    return [r for r in found if r.kind in (RECORD_TYPES[record], 5)]


def analyze_domain(
    name: str,
    server: str | None = None,
    *,
    timeout: float = 2.0,
    transport: Transport | None = None,
) -> DNSReport:
    """Collect common records for ``name`` and note missing mail and CA protections."""
    name = name.strip().rstrip(".")
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        raise UsageError(f"Invalid domain name {name!r}") from None
    if not _NAME.fullmatch(name):
        raise UsageError(f"Invalid domain name {name!r}")
    address = server or system_resolver()
    if address is None:
        raise ResolutionError("No DNS server is configured", hint="Enter a resolver address.")
    try:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        socket.inet_pton(family, address)
    except OSError:
        raise UsageError("The DNS server must be an IP address") from None
    endpoint = Endpoint(address, address, family)
    ctx = ScanContext(Scope([address], True), timeout=timeout, rate=20, transport=transport)
    report = DNSReport(name, address)
    for kind in RECORD_TYPES:
        try:
            report.records[kind] = lookup(endpoint, name, kind, ctx, timeout)
        except (ResolutionError, OSError) as exc:
            report.errors[kind] = str(exc) or type(exc).__name__
            if not report.records and len(report.errors) >= 2 and "NXDOMAIN" not in str(exc):
                raise ResolutionError(f"{address} did not answer: {exc}") from exc
    dmarc: list[Record] | None = None
    if receives_mail(report):
        try:
            dmarc = lookup(endpoint, f"_dmarc.{name}", "TXT", ctx, timeout)
        except ResolutionError as exc:
            dmarc = [] if str(exc) == "NXDOMAIN" else None
        except OSError:
            dmarc = None
    report.notes = hygiene(report, dmarc)
    return report


def receives_mail(report: DNSReport) -> bool:
    """True if an MX record names a server. A null MX ("0 .", RFC 7505) means "no mail here"."""
    return any(not r.data.endswith("<root>") for r in report.records.get("MX", []))


def hygiene(report: DNSReport, dmarc: list[Record] | None) -> list[DNSNote]:
    """Notes backed by successful lookups only. A failed lookup never produces "missing"."""
    notes: list[DNSNote] = []
    if receives_mail(report) and "TXT" in report.records:
        spf = [r.data for r in report.records["TXT"] if r.data.lower().startswith("v=spf1")]
        if not spf:
            notes.append(
                DNSNote(
                    "low",
                    "No SPF record on a domain that receives mail",
                    "TXT lookup returned no v=spf1 record",
                )
            )
        elif len(spf) > 1:
            notes.append(
                DNSNote(
                    "medium",
                    "Several SPF records (receivers treat this as an error)",
                    " | ".join(spf),
                )
            )
        elif spf[0].rstrip().endswith("+all"):
            notes.append(
                DNSNote("high", "SPF allows any server to send mail for this domain", spf[0])
            )
    if dmarc is not None:
        policy = [r.data for r in dmarc if r.data.lower().startswith("v=dmarc1")]
        if not policy:
            notes.append(
                DNSNote(
                    "low",
                    "No DMARC policy on a domain that receives mail",
                    f"_dmarc.{report.name} has no v=DMARC1 record",
                )
            )
        elif re.search(r"\bp\s*=\s*none", policy[0], re.IGNORECASE):
            notes.append(DNSNote("informational", "DMARC only monitors (p=none)", policy[0]))
    if len({r.data for r in report.records.get("NS", [])}) == 1:
        notes.append(DNSNote("low", "Only one name server", report.records["NS"][0].data))
    if "CAA" in report.records and not report.records["CAA"] and report.records.get("SOA"):
        notes.append(
            DNSNote(
                "informational",
                "No CAA record: any public CA may issue certificates",
                "CAA lookup returned no record",
            )
        )
    return notes
