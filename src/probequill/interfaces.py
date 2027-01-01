"""Local network interfaces, default gateway and neighbour (ARP/NDP) cache. Read-only, no root.

Uses the operating system's own tools with fixed argument lists (never a shell), because the
standard library exposes interface names but not addresses. Parsers are pure functions, so they
are tested against captured output from each platform.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

_MAC = re.compile(r"(?i)\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b")


@dataclass(frozen=True)
class Interface:
    name: str
    up: bool = False
    mac: str | None = None
    mtu: int | None = None
    ipv4: tuple[str, ...] = ()  # CIDR notation, e.g. 192.168.1.5/24
    ipv6: tuple[str, ...] = ()

    @property
    def is_loopback(self) -> bool:
        return any(ipaddress.ip_interface(a).ip.is_loopback for a in self.ipv4 + self.ipv6)


@dataclass(frozen=True)
class LocalNetwork:
    interfaces: list[Interface] = field(default_factory=list)
    gateway: str | None = None
    gateway_interface: str | None = None

    def on_link(self, address: str) -> Interface | None:
        """The up interface whose subnet contains ``address`` (directly reachable), if any."""
        ip = ipaddress.ip_address(address)
        for item in self.interfaces:
            if item.up and any(
                ip in ipaddress.ip_interface(cidr).network
                for cidr in (item.ipv4 if ip.version == 4 else item.ipv6)
            ):
                return item
        return None

    @property
    def primary(self) -> Interface | None:
        return next((i for i in self.interfaces if i.name == self.gateway_interface), None)


def normalize_mac(value: str) -> str:
    """macOS prints ``f0:9:d:6:f9:a2``; return the zero-padded form."""
    return ":".join(part.zfill(2) for part in re.split("[:-]", value.lower()))


def _run(*argv: str) -> str:
    path = shutil.which(argv[0], path="/sbin:/usr/sbin:/bin:/usr/bin") or shutil.which(argv[0])
    if path is None:
        return ""
    try:
        done = subprocess.run(  # noqa: S603 - fixed argument lists only
            [path, *argv[1:]], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout


def parse_ifconfig(text: str) -> list[Interface]:
    """Parse BSD/macOS ``ifconfig`` output."""
    found: list[Interface] = []
    for block in re.split(r"(?m)^(?=\S)", text):
        head = re.match(r"([\w.-]+): flags=\w+<([^>]*)>(?:.*?mtu (\d+))?", block)
        if not head:
            continue
        v4 = [
            f"{ip}/{int(mask, 16).bit_count()}"
            for ip, mask in re.findall(r"inet (\S+)(?: --> \S+)? netmask 0x([0-9a-f]{8})", block)
        ]
        v6 = [
            f"{ip}/{prefix}"
            for ip, prefix in re.findall(r"inet6 ([0-9a-f:]+)(?:%\S+)? prefixlen (\d+)", block)
        ]
        mac = re.search(r"ether ([0-9a-f:]{11,17})", block)
        flags = head.group(2).split(",")
        inactive = "status: inactive" in block
        found.append(
            Interface(
                head.group(1),
                "UP" in flags and not inactive,
                mac.group(1) if mac else None,
                int(head.group(3)) if head.group(3) else None,
                tuple(v4),
                tuple(v6),
            )
        )
    return found


def parse_ip_addr(text: str) -> list[Interface]:
    """Parse Linux ``ip addr`` output."""
    found: list[Interface] = []
    for block in re.split(r"(?m)^(?=\d+: )", text):
        head = re.match(r"\d+: ([^:@\s]+)(?:@\S+)?: <([^>]*)> mtu (\d+)", block)
        if not head:
            continue
        mac = re.search(r"link/ether ([0-9a-f:]{17})", block)
        found.append(
            Interface(
                head.group(1),
                "UP" in head.group(2).split(","),
                mac.group(1) if mac else None,
                int(head.group(3)),
                tuple(re.findall(r"inet (\d[\d.]+/\d+)", block)),
                tuple(re.findall(r"inet6 ([0-9a-f:]+/\d+)", block)),
            )
        )
    return found


def parse_ipconfig(text: str) -> list[Interface]:
    """Parse English-language Windows ``ipconfig /all`` output."""
    found: list[Interface] = []
    for head, block in re.findall(
        r"(?m)^(\S[^\r\n]*adapter [^\r\n]+):\r?\n((?:\s.*\n?|\r?\n)*)", text
    ):
        ips = re.findall(r"IPv4 Address[ .]*: ([\d.]+)", block)
        masks = re.findall(r"Subnet Mask[ .]*: ([\d.]+)", block)
        mac = re.search(r"Physical Address[ .]*: ([0-9A-F-]{17})", block)
        found.append(
            Interface(
                head.split("adapter ", 1)[1],
                "Media disconnected" not in block and bool(ips),
                normalize_mac(mac.group(1)) if mac else None,
                None,
                tuple(
                    str(ipaddress.ip_interface(f"{ip}/{mask}"))
                    for ip, mask in zip(ips, masks, strict=False)
                ),
            )
        )
    return found


def parse_neighbors(text: str) -> dict[str, str]:
    """Map IP -> MAC from ``arp -an``, ``ip neigh`` or Windows ``arp -a``. Skips incomplete."""
    table: dict[str, str] = {}
    for line in text.splitlines():
        if "incomplete" in line.lower() or "FAILED" in line:
            continue
        ip = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", line)
        mac = _MAC.search(line)
        if not ip or not mac:
            continue
        hardware = normalize_mac(mac.group(1))
        if hardware in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or hardware[:2] == "01":
            continue  # broadcast and multicast entries are not hosts
        table[ip.group(1)] = hardware
    return table


def neighbor_table() -> dict[str, str]:
    """Hosts the kernel has resolved at layer 2. An entry proves that a device answered ARP."""
    if sys.platform.startswith("linux"):
        return parse_neighbors(_run("ip", "neigh"))
    return parse_neighbors(_run("arp", "-a" if sys.platform == "win32" else "-an"))


def local_network() -> LocalNetwork:
    """Collect interfaces and the default route. Returns empty fields when a tool is missing."""
    if sys.platform.startswith("linux"):
        route = re.search(r"default via (\S+) dev (\S+)", _run("ip", "route"))
        items = parse_ip_addr(_run("ip", "addr"))
        pair = (route.group(1), route.group(2)) if route else (None, None)
    elif sys.platform == "win32":
        text = _run("ipconfig", "/all")
        items = parse_ipconfig(text)
        found = re.search(r"Default Gateway[ .]*: (\d[\d.]+)", text)
        gateway = found.group(1) if found else None
        link = next(
            (
                i.name
                for i in items
                if gateway
                and any(
                    ipaddress.ip_address(gateway) in ipaddress.ip_interface(a).network
                    for a in i.ipv4
                )
            ),
            None,
        )
        pair = (gateway, link)
    else:
        text = _run("route", "-n", "get", "default")
        gate, dev = re.search(r"gateway: (\S+)", text), re.search(r"interface: (\S+)", text)
        items = parse_ifconfig(_run("ifconfig", "-a"))
        pair = (gate.group(1) if gate else None, dev.group(1) if dev else None)
    return LocalNetwork(items, pair[0], pair[1])
