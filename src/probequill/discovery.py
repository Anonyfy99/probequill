"""Unprivileged host discovery for explicitly authorized targets.

Evidence used, none of which needs root:

* An ICMP echo reply, where the OS offers datagram ICMP sockets (see :mod:`probequill.icmp`).
* SYN-ACK (open) **or** RST (closed) proves the host is up: something answered.
* A completed neighbour-cache (ARP) entry. Probing a host on the local subnet makes the kernel
  resolve its MAC address, so a firewalled device that drops every packet still shows up.
* "Host/network unreachable" from the local stack is reported as ``unreachable``.
* Silence is ``unknown`` — firewalls drop probes, so silence never proves a host is down.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from probequill.errors import ScanCancelled, UsageError
from probequill.icmp import ping
from probequill.interfaces import neighbor_table
from probequill.models import Endpoint, HostStatus
from probequill.net import ScanContext, default_context, probe_tcp

DISCOVERY_PORTS = (80, 443, 22, 445, 3389)
MAX_DISCOVERY_PORTS = 16


def discover_one(
    endpoint: Endpoint,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
    timeout: float = 0.5,
    ctx: ScanContext | None = None,
) -> HostStatus:
    """Probe ``ports`` in order and stop at the first conclusive answer."""
    if not 0 < timeout <= 30:
        raise UsageError("Timeout must be between 0 and 30 seconds")
    if not ports or len(ports) > MAX_DISCOVERY_PORTS or any(not 1 <= p <= 65535 for p in ports):
        raise UsageError(f"Specify 1-{MAX_DISCOVERY_PORTS} valid discovery ports")
    context = ctx or default_context(timeout)
    unreachable: str | None = None
    echo = ping(endpoint, context, timeout)
    if echo is not None:
        return HostStatus(
            endpoint.host,
            endpoint.address,
            "up",
            "ICMP echo reply received",
            method="icmp-echo",
            latency_ms=echo,
        )
    for port in ports:
        outcome, _ = probe_tcp(endpoint, port, context)
        if outcome.state == "open":
            return HostStatus(
                endpoint.host,
                endpoint.address,
                "up",
                f"TCP {port} accepted the connection",
                latency_ms=outcome.latency_ms,
            )
        if outcome.state == "closed":
            return HostStatus(
                endpoint.host,
                endpoint.address,
                "up",
                f"TCP {port} refused (RST): the host responded",
                latency_ms=outcome.latency_ms,
            )
        if "unreachable" in outcome.reason.lower():
            unreachable = outcome.reason
            break  # Routing failures apply to every port; stop probing.
    if unreachable:
        return HostStatus(endpoint.host, endpoint.address, "unreachable", unreachable)
    probed = ",".join(map(str, ports))
    return HostStatus(
        endpoint.host,
        endpoint.address,
        "unknown",
        f"No TCP answer on ports {probed}; host may be down or filtering probes",
    )


def discover_hosts(
    endpoints: list[Endpoint],
    *,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
    timeout: float = 0.5,
    workers: int = 8,
    ctx: ScanContext | None = None,
    progress: Callable[[], None] | None = None,
) -> list[HostStatus]:
    """Discover many hosts concurrently; results keep the input order."""
    if not 1 <= workers <= 64:
        raise UsageError("Discovery workers must be 1-64")
    if not endpoints or len(endpoints) > 4096:
        raise UsageError("Select 1-4096 hosts")
    context = ctx or default_context(timeout)

    def task(endpoint: Endpoint) -> HostStatus:
        try:
            return discover_one(endpoint, ports, timeout, context)
        except ScanCancelled:
            return HostStatus(endpoint.host, endpoint.address, "unknown", "Cancelled")
        finally:
            if progress is not None:
                progress()

    with ThreadPoolExecutor(
        max_workers=min(workers, len(endpoints)), thread_name_prefix="pq-discover"
    ) as pool:
        try:
            statuses = list(pool.map(task, endpoints))
        except KeyboardInterrupt:
            context.cancel.set()
            raise
    return statuses if context.transport is not None else _apply_neighbors(statuses)


def _apply_neighbors(statuses: list[HostStatus]) -> list[HostStatus]:
    """Upgrade silent hosts that answered ARP. Loopback and routed hosts never appear there."""
    if all(s.state == "up" for s in statuses):
        return statuses
    table = neighbor_table()
    return [
        replace(
            s,
            state="up",
            method="arp-cache",
            evidence=f"In the ARP cache as {table[s.address]}: answered now or within the last "
            "minutes, but ignores ICMP and TCP probes",
        )
        if s.state != "up" and s.address in table
        else s
        for s in statuses
    ]
