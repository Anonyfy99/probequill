"""Bounded multi-host target expansion; every endpoint goes through Scope."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from probequill.errors import UsageError
from probequill.models import Endpoint
from probequill.scope import Scope

MAX_HOSTS = 1024


def read_target_file(path: Path, *, max_lines: int = 1024) -> list[str]:
    """Read IPs/CIDRs/hostnames, one per line. No shell-like syntax is accepted."""
    if not path.is_file():
        raise UsageError(f"Target file not found: {path}")
    if path.stat().st_size > 65_536:
        raise UsageError("Target file is too large (64 KiB maximum)")
    lines = [
        line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8").splitlines()
    ]
    targets = [line for line in lines if line]
    if len(targets) > max_lines:
        raise UsageError(f"Target file exceeds {max_lines} entries")
    return targets


def expand_targets(
    specs: list[str], scope: Scope, *, max_hosts: int = 64, exclude: list[str] | None = None
) -> list[Endpoint]:
    """Expand only explicitly given specs, including CIDRs, with hard size bounds.

    Expand CIDRs before DNS calls; each host is then rechecked by Scope.resolve.
    Both the original host and the pinned IP are considered for exclusions.
    """
    if not 1 <= max_hosts <= MAX_HOSTS:
        raise UsageError(f"Host limit must be 1-{MAX_HOSTS}")
    if not specs:
        raise UsageError("Supply at least one target or a --targets-file")
    excluded_names: set[str] = set()
    excluded_nets = []
    for item in exclude or []:
        try:
            excluded_nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            excluded_names.add(item.strip().rstrip(".").lower())
    expanded: list[str] = []
    for spec in specs:
        spec = spec.strip()
        if not spec:
            raise UsageError("Empty target spec")
        if "/" in spec and not spec.startswith(("http:", "https:")):
            try:
                network = ipaddress.ip_network(spec, strict=False)
            except ValueError as exc:
                raise UsageError(f"Invalid target CIDR {spec!r}") from exc
            if network.num_addresses > max_hosts + 2:
                raise UsageError(
                    f"CIDR {spec} is too large for --max-hosts {max_hosts}",
                    hint="Select a smaller range or raise --max-hosts (max 1024).",
                )
            for address in network.hosts():
                expanded.append(str(address))
        else:
            expanded.append(spec)
        if len(expanded) > max_hosts + 2 * len(specs):
            raise UsageError("Expanded targets exceed the safe host limit")
    result: list[Endpoint] = []
    seen: set[tuple[int, str]] = set()
    for target in expanded:
        if target.lower() in excluded_names:
            continue
        endpoint = scope.resolve(target)
        ip = ipaddress.ip_address(endpoint.address)
        if endpoint.host in excluded_names or any(ip in net for net in excluded_nets):
            continue
        key = (endpoint.family, endpoint.address)
        if key not in seen:
            result.append(endpoint)
            seen.add(key)
        if len(result) > max_hosts:
            raise UsageError(f"Too many resolved targets; maximum {max_hosts}")
    if not result:
        raise UsageError("No targets remain after exclusions")
    return result
