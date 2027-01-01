"""Scan options, built-in profiles, and optional TOML configuration files.

Precedence (lowest to highest): built-in defaults -> profile -> config file profile -> CLI flags.

A config file (``probequill.toml`` in the working directory, or ``--config PATH``) may contain::

    [scope]
    allow = ["127.0.0.1", "192.168.56.0/24"]

    [profiles.lab]
    ports = "top100"
    timeout = 1.5
    workers = 16
    rate = 100
    retries = 1
    discover = true
    services = true
"""

from __future__ import annotations

import tomllib
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path
from typing import Any

from probequill.errors import UsageError

DEFAULT_CONFIG_NAME = "probequill.toml"


@dataclass(frozen=True)
class ScanOptions:
    ports: str = "top"
    tcp_scan: bool = True
    full_ports: bool = False
    udp_ports: str | None = None
    udp_all_probes: bool = False
    timeout: float = 1.0
    retries: int = 1
    workers: int = 16
    rate: float = 200.0
    discover: bool = False
    discovery_ports: str = "80,443,22,445,3389"
    only_responsive: bool = False
    services: bool = False
    web: bool = False
    tls: bool = False
    check_legacy_tls: bool = True
    follow_redirects: bool = True
    max_redirects: int = 5
    max_response_bytes: int = 65_536
    show_closed: bool = False
    max_service_ports: int = 64

    def validate(self) -> ScanOptions:
        if not 0.05 <= self.timeout <= 30:
            raise UsageError("--timeout must be between 0.05 and 30 seconds")
        if not 0 <= self.retries <= 5:
            raise UsageError("--retries must be between 0 and 5")
        if not 1 <= self.workers <= 64:
            raise UsageError("--workers must be between 1 and 64")
        if not 0 <= self.rate <= 10_000:
            raise UsageError("--rate must be between 0 (unlimited) and 10000 per second")
        if not 0 <= self.max_redirects <= 10:
            raise UsageError("max_redirects must be between 0 and 10")
        if not 1024 <= self.max_response_bytes <= 5_000_000:
            raise UsageError("max_response_bytes must be between 1 KiB and 5 MB")
        if not 1 <= self.max_service_ports <= 1024:
            raise UsageError("max_service_ports must be between 1 and 1024")
        return self


PROFILES: dict[str, dict[str, Any]] = {
    "quick": {"ports": "web", "timeout": 0.8, "retries": 0},
    "default": {},
    "balanced": {"ports": "top100", "timeout": 1.0},
    "thorough": {"ports": "1-1024", "timeout": 1.5, "retries": 2},
    "full": {"ports": "all", "full_ports": True, "timeout": 1.0, "workers": 32, "rate": 500},
    "gentle": {"ports": "top", "workers": 4, "rate": 20, "timeout": 2.0, "retries": 2},
}
PROFILE_DESCRIPTIONS = {
    "quick": "Web ports only (80,443,8000,8080,8443); fastest.",
    "default": "22 common service ports, 16 workers, 200 conn/s.",
    "balanced": "~100 common ports.",
    "thorough": "Ports 1-1024 with 2 retries.",
    "full": "All 65,535 TCP ports (requires --full-ports confirmation).",
    "gentle": "Common ports, 4 workers, 20 conn/s: for fragile or production hosts.",
}

_OPTION_FIELDS = {f.name for f in fields(ScanOptions)}


def load_config(path: Path | None) -> dict[str, Any]:
    """Load a TOML config. Returns {} if no path was given and no default file exists."""
    if path is None:
        default = Path.cwd() / DEFAULT_CONFIG_NAME
        if not default.is_file():
            return {}
        path = default
    if not path.is_file():
        raise UsageError(f"Config file not found: {path}")
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"Invalid TOML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise UsageError("Config root must be a table")
    return data


def profile_names(config: dict[str, Any]) -> list[str]:
    return sorted(set(PROFILES) | set(config.get("profiles", {})))


def resolve_options(
    profile: str | None,
    config: dict[str, Any],
    overrides: dict[str, Any],
    base: ScanOptions | None = None,
) -> ScanOptions:
    """Merge defaults, built-in profile, config profile, and explicit CLI overrides."""
    options = base or ScanOptions()
    merged: dict[str, Any] = {}
    if profile:
        user_profiles = config.get("profiles", {})
        if profile not in PROFILES and profile not in user_profiles:
            raise UsageError(
                f"Unknown profile {profile!r}",
                hint=f"Available: {', '.join(profile_names(config))}",
            )
        merged.update(PROFILES.get(profile, {}))
        merged.update(user_profiles.get(profile, {}))
    unknown = set(merged) - _OPTION_FIELDS
    if unknown:
        raise UsageError(f"Unknown option(s) in profile {profile!r}: {', '.join(sorted(unknown))}")
    merged.update({k: v for k, v in overrides.items() if v is not None})
    try:
        return replace(options, **merged).validate()
    except TypeError as exc:
        raise UsageError(f"Invalid configuration value: {exc}") from exc


def config_allow(config: dict[str, Any]) -> list[str]:
    scope = config.get("scope", {})
    allow = scope.get("allow", []) if isinstance(scope, dict) else []
    if not isinstance(allow, list) or not all(isinstance(a, str) for a in allow):
        raise UsageError("[scope] allow must be a list of strings")
    return allow


def options_dict(options: ScanOptions) -> dict[str, Any]:
    return asdict(options)


@dataclass
class OutputOptions:
    output_dir: Path = Path("reports")
    formats: tuple[str, ...] = ("json", "html")
    save: bool = True
    extra: dict[str, Any] = field(default_factory=dict)
