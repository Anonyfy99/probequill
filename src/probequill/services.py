"""Service identification facade (v0.2 API) backed by :mod:`probequill.fingerprint`.

v0.2 labelled ports by number when no greeting arrived (8080 -> "http"). v1.0 removed that:
identification now requires protocol evidence. ``PORT_HINTS`` is only used for display hints and
probe ordering, never as a conclusion.
"""

from __future__ import annotations

from probequill.fingerprint import fingerprint_service, match_greeting
from probequill.models import Endpoint, ServiceResult
from probequill.net import ScanContext

# Conventional assignments (IANA). Used for display hints only — never as evidence.
PORT_HINTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}
PORT_GUESSES = PORT_HINTS  # v0.2 name


def identify_banner(banner: bytes) -> tuple[str, str]:
    """Return (service, evidence) only when the greeting bytes support it."""
    found = match_greeting(banner[:1024])
    if found is None or found.service == "ftp-or-smtp":
        return "unknown", "No recognizable greeting"
    return found.service, found.evidence[:120]


def inspect_service(
    endpoint: Endpoint, port: int, timeout: float = 1.0, ctx: ScanContext | None = None
) -> ServiceResult:
    """Identify one open port (greeting first, then harmless probes)."""
    return fingerprint_service(endpoint, port, timeout=timeout, ctx=ctx)
