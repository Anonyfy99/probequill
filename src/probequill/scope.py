"""Allowlist enforcement, one-time DNS resolution (pinning), and per-connection scope checks.

The guarantees this module provides:

1. A target is only accepted when it is explicitly allowlisted, by exact name, exact IP, or CIDR.
2. A hostname is resolved **once per run**. The chosen address is pinned and every later lookup of
   the same name returns the same pinned Endpoint, so DNS rebinding cannot move the scan.
3. :meth:`Scope.check_address` is called by the connection layer (``probequill.net``) immediately
   before every socket connect, so a programming error elsewhere cannot dial an unchecked IP.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from collections.abc import Callable
from typing import Any

from probequill.errors import ResolutionError, ScopeError
from probequill.models import Endpoint

__all__ = ["Scope", "ScopeError", "normalize_host"]

_HOST_RE = re.compile(r"^[a-zA-Z0-9_](?:[a-zA-Z0-9_.-]{0,251}[a-zA-Z0-9])?$")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def normalize_host(host: str) -> str:
    """Return a canonical bare hostname or IP literal, or raise ScopeError."""
    host = host.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or len(host) > 253 or any(ch in host for ch in "/\\@?#\x00 "):
        raise ScopeError(
            "Specify a bare hostname or IP address, not a URL or path",
            hint="For web targets use the 'web' command with a full URL.",
        )
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if not _HOST_RE.fullmatch(host) or ".." in host:
            raise ScopeError(f"Invalid hostname: {host!r}") from None
        return host


# v0.2 private name kept for compatibility.
_normalize_host = normalize_host


class Scope:
    """An explicit allowlist plus a pinned-resolution cache.

    ``allow`` entries may be IP addresses, CIDR networks, or hostnames. A hostname entry
    authorizes whatever that name resolves to *at the time of the first lookup*; the address is
    then pinned for the rest of the run.
    """

    def __init__(
        self, allow: list[str], authorized: bool, resolver: Callable[..., Any] | None = None
    ) -> None:
        # The sandbox supplies its own resolver so lab names never reach a real DNS server.
        self._resolver = resolver
        if not authorized:
            raise ScopeError(
                "Authorization not confirmed",
                hint="Pass --authorized to affirm you have explicit permission to test the target.",
            )
        if not allow:
            raise ScopeError(
                "At least one explicit --allow hostname, IP, or CIDR is required",
                hint="Example: --allow 192.168.56.0/24 or --allow lab.example.internal",
            )
        self.allow = [item.strip() for item in allow if item.strip()]
        self.networks: list[IPNetwork] = []
        self.hostnames: set[str] = set()
        for candidate in self.allow:
            try:
                network = ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                self.hostnames.add(normalize_host(candidate))
            else:
                if network.prefixlen == 0:
                    raise ScopeError("A wildcard /0 allowlist is not permitted")
                self.networks.append(network)
        self._pinned: dict[str, Endpoint] = {}
        self._approved_addresses: set[str] = set()
        self._lock = threading.Lock()

    # -- address checks ---------------------------------------------------------------------
    def address_in_networks(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip in network for network in self.networks)

    def check_address(self, address: str) -> None:
        """Raise ScopeError unless ``address`` is allowlisted or was pinned for an allowed name.

        Called before every outbound connection.
        """
        try:
            canonical = str(ipaddress.ip_address(address))
        except ValueError as exc:
            raise ScopeError(f"Refusing to connect to non-IP destination {address!r}") from exc
        with self._lock:
            approved = canonical in self._approved_addresses
        if not approved and not self.address_in_networks(canonical):
            raise ScopeError(f"Connection to {canonical} blocked: outside the authorized scope")

    def is_host_allowed(self, host: str) -> bool:
        """True if ``host`` would be accepted by :meth:`resolve` (without resolving)."""
        try:
            host = normalize_host(host)
        except ScopeError:
            return False
        try:
            return self.address_in_networks(host)
        except ValueError:
            return host in self.hostnames or host in self._pinned

    # -- resolution ---------------------------------------------------------------------------
    def resolve(self, host: str) -> Endpoint:
        """Resolve ``host`` once, select an in-scope address, and pin it."""
        host = normalize_host(host)
        with self._lock:
            pinned = self._pinned.get(host)
        if pinned is not None:
            return pinned
        try:
            infos = (self._resolver or socket.getaddrinfo)(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ResolutionError(
                f"Cannot resolve target {host!r}: {exc.strerror or exc}",
                hint="Check the hostname, your DNS settings, or use an IP address.",
            ) from exc
        candidates = sorted(
            {
                (family, str(sockaddr[0]).split("%", 1)[0])
                for family, _, _, _, sockaddr in infos
                if family in (socket.AF_INET, socket.AF_INET6)
            },
            key=lambda pair: (pair[0] != socket.AF_INET, pair[1]),
        )
        if not candidates:
            raise ResolutionError("No IPv4 or IPv6 address resolved for the target")
        allowed_by_name = host in self.hostnames
        allowed = [
            (family, address)
            for family, address in candidates
            if allowed_by_name or self.address_in_networks(address)
        ]
        if not allowed:
            shown = ", ".join(address for _, address in candidates[:4])
            raise ScopeError(
                f"Target {host} resolves outside the explicit --allow scope ({shown})",
                hint="Add the exact host, IP, or CIDR to --allow only if you are authorized.",
            )
        # Never rotate among DNS answers after selection: all probes use the same IP.
        family, address = allowed[0]
        endpoint = Endpoint(host=host, address=address, family=family)
        with self._lock:
            # A concurrent resolve of the same name keeps the first pinned answer.
            endpoint = self._pinned.setdefault(host, endpoint)
            self._approved_addresses.add(endpoint.address)
        return endpoint

    @property
    def pinned(self) -> dict[str, str]:
        with self._lock:
            return {name: ep.address for name, ep in self._pinned.items()}
