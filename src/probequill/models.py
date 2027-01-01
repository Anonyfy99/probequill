"""Typed, JSON-serializable data models shared by every ProbeQuill module.

Design rules:

* Every result records *evidence* (what was actually observed) next to its conclusion.
* Nothing here performs I/O. Modules produce these objects; reporting consumes them.
* ``to_dict()`` output is the on-disk report format (schema version 3, see docs/report-schema.md).
"""

from __future__ import annotations

import socket
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from probequill import __version__

SCHEMA_VERSION = 3

SEVERITIES = ("critical", "high", "medium", "low", "informational")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
FINDING_CATEGORIES = ("misconfiguration", "potential", "informational")
CONFIDENCE_LEVELS = ("high", "medium", "low")


def timestamp() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def family_name(family: int) -> str:
    return "ipv6" if family == socket.AF_INET6 else "ipv4"


@dataclass(frozen=True)
class Endpoint:
    """A scope-approved target with its DNS answer pinned.

    ``address`` is the only thing that is ever dialed. ``host`` is used for the HTTP Host header
    and TLS SNI. Never resolve ``host`` again after an Endpoint has been created.
    """

    host: str
    address: str
    family: int

    @property
    def label(self) -> str:
        return self.host if self.host == self.address else f"{self.host} ({self.address})"


@dataclass(frozen=True)
class PortResult:
    """Outcome of TCP connect probes against one port.

    state: ``open`` (handshake completed), ``closed`` (RST / connection refused), or
    ``unknown`` (timeout, unreachable, or local error — the port may be filtered).
    """

    port: int
    state: str
    reason: str
    protocol: str = "tcp"
    latency_ms: float | None = None
    attempts: int = 1


@dataclass(frozen=True)
class UDPResult:
    """Outcome of a UDP probe.

    state: ``open`` (a datagram came back), ``closed`` (ICMP port unreachable surfaced as
    ECONNREFUSED), ``open|filtered`` (silence), or ``unknown`` (local error).
    """

    port: int
    state: str
    reason: str
    response_bytes: int = 0
    protocol: str = "udp"
    probe: str = "generic"
    service: str | None = None
    evidence: str | None = None


@dataclass(frozen=True)
class HostStatus:
    """Host discovery outcome. Never claims a host is down from silence alone.

    state: ``up`` (some TCP port answered with SYN-ACK or RST), ``unreachable`` (the local
    network stack reported no route / host unreachable), or ``unknown`` (no conclusive answer).
    """

    host: str
    address: str
    state: str
    evidence: str
    method: str = "tcp-connect"
    latency_ms: float | None = None


@dataclass(frozen=True)
class ServiceResult:
    """Evidence-based identification of the service on one TCP port.

    ``service`` is ``unknown`` unless a protocol response supported a conclusion. ``product``
    and ``version`` are only set when the server itself disclosed them.
    """

    port: int
    service: str
    product: str | None = None
    version: str | None = None
    confidence: str = "low"  # high | medium | low
    method: str = "none"
    evidence: str = ""
    protocol: str = "tcp"
    tls: bool = False
    banner: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    # v0.2 compatibility: ServiceResult.name used to be the field name.
    @property
    def name(self) -> str:
        return self.service

    @property
    def display_name(self) -> str:
        if self.tls and self.service not in ("https", "tls"):
            return f"{self.service}/tls"
        return self.service


# v0.2 compatibility alias (fingerprint.FingerprintResult).
FingerprintResult = ServiceResult


@dataclass(frozen=True)
class RedirectHop:
    url: str
    status: int
    location: str | None
    in_scope: bool = True
    note: str | None = None


@dataclass(frozen=True)
class HTTPResult:
    """One HTTP(S) inspection, including any scope-checked redirect hops.

    Header values are truncated; Set-Cookie values are never stored (only cookie attributes).
    The body is never stored; only its size, content type, and <title> are kept.
    """

    port: int
    scheme: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    redirect_present: bool = False
    error: str | None = None
    url: str | None = None
    final_url: str | None = None
    reason: str | None = None
    http_version: str | None = None
    title: str | None = None
    content_type: str | None = None
    body_bytes: int = 0
    body_truncated: bool = False
    redirects: list[RedirectHop] = field(default_factory=list)
    redirect_blocked: str | None = None
    tls_verified: bool | None = None
    auth_schemes: list[str] = field(default_factory=list)
    final_status: int | None = None
    final_headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class TLSResult:
    """TLS handshake facts and certificate metadata for one port."""

    port: int
    verified: bool
    subject: str | None = None
    issuer: str | None = None
    san_dns: list[str] = field(default_factory=list)
    expires_at: str | None = None
    days_remaining: int | None = None
    protocol: str | None = None
    cipher: str | None = None
    error: str | None = None
    chain_trusted: bool | None = None
    hostname_match: bool | None = None
    self_signed: bool | None = None
    san_ip: list[str] = field(default_factory=list)
    not_before: str | None = None
    cipher_bits: int | None = None
    key_type: str | None = None
    key_bits: int | None = None
    signature_algorithm: str | None = None
    verify_error: str | None = None
    legacy_protocols: dict[str, str] = field(default_factory=dict)
    server_name: str | None = None


@dataclass(frozen=True)
class Finding:
    """A security observation tied to concrete evidence.

    category:
      * ``misconfiguration`` — verified directly from the evidence (e.g., expired certificate).
      * ``potential`` — plausible risk that needs manual validation (e.g., database exposed).
      * ``informational`` — context worth knowing, not a weakness by itself.
    """

    finding_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    asset: str
    port: int | None
    protocol: str | None
    service: str | None
    description: str
    evidence: str
    impact: str
    remediation: str
    references: list[str] = field(default_factory=list)
    detected_at: str = field(default_factory=timestamp)
    source: str = "probequill"


@dataclass
class HostResult:
    """Everything observed about one pinned endpoint."""

    target: str
    address: str
    family: str = "ipv4"
    discovery: HostStatus | None = None
    ports: list[PortResult] = field(default_factory=list)
    udp: list[UDPResult] = field(default_factory=list)
    services: list[ServiceResult] = field(default_factory=list)
    http: list[HTTPResult] = field(default_factory=list)
    tls: list[TLSResult] = field(default_factory=list)
    tcp_ports_scanned: str = ""  # compact range spec, e.g. "1-1024,8080"
    udp_ports_scanned: str = ""
    closed_ports_omitted: int = 0
    scanned: bool = True
    notes: list[str] = field(default_factory=list)

    @classmethod
    def for_endpoint(cls, endpoint: Endpoint) -> HostResult:
        return cls(
            target=endpoint.host, address=endpoint.address, family=family_name(endpoint.family)
        )

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]

    def service_for(self, port: int) -> ServiceResult | None:
        return next((s for s in self.services if s.port == port), None)


@dataclass
class ScanStats:
    """Real measurements gathered while scanning (never estimated)."""

    tcp_attempts: int = 0
    tcp_open: int = 0
    tcp_closed: int = 0
    tcp_unknown: int = 0
    tcp_timeouts: int = 0
    tcp_retries: int = 0
    udp_probes: int = 0
    service_probes: int = 0
    http_requests: int = 0
    tls_handshakes: int = 0
    tcp_scan_seconds: float = 0.0
    duration_seconds: float = 0.0

    @property
    def attempts_per_second(self) -> float | None:
        """TCP connection attempts per second during the TCP scan phase only."""
        if self.tcp_scan_seconds <= 0:
            return None
        return round(self.tcp_attempts / self.tcp_scan_seconds, 1)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["attempts_per_second"] = self.attempts_per_second
        return data


@dataclass
class Assessment:
    """A complete ProbeQuill run. Serialized as report schema v3."""

    command: str
    started_at: str = field(default_factory=timestamp)
    finished_at: str = ""
    duration_seconds: float = 0.0
    status: str = "completed"  # completed | interrupted | failed
    scope: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)
    hosts: list[HostResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    limitations: list[str] = field(default_factory=list)
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    synthetic: bool = False  # True only for demo/fixture data; rendered prominently

    # v0.2 compatibility helpers -------------------------------------------------------------
    @property
    def target(self) -> str:
        return self.hosts[0].target if self.hosts else ", ".join(self.targets)

    @property
    def resolved_address(self) -> str:
        return self.hosts[0].address if self.hosts else ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["stats"] = self.stats.to_dict()
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": "ProbeQuill",
            "tool_version": __version__,
            **data,
        }
