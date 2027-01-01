"""ProbeQuill command-line interface (Typer + Rich).

Output conventions:

* Human-readable tables go to **stdout**; progress bars, warnings, and errors go to **stderr**.
* ``--json`` prints exactly one JSON document to stdout and nothing else, for scripting.
* Exit codes are documented in :class:`probequill.errors.ExitCode`.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import ssl
import sys
import uuid
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from probequill import __version__
from probequill.audit import record
from probequill.compare import compare_files
from probequill.config import (
    PROFILE_DESCRIPTIONS,
    PROFILES,
    ScanOptions,
    config_allow,
    load_config,
    profile_names,
    resolve_options,
)
from probequill.engine import run_assessment, run_tls, run_web
from probequill.errors import ExitCode, ProbeQuillError, ScopeError, UsageError
from probequill.findings import severity_counts
from probequill.interop import export_report, import_nmap_xml
from probequill.models import SEVERITIES, SEVERITY_RANK, Assessment
from probequill.net import ScanContext
from probequill.reporting import FORMATS, regenerate, write_formats
from probequill.scanner import MAX_EXTENDED_PORTS, MAX_PORTS, parse_ports
from probequill.scope import Scope, normalize_host
from probequill.targets import expand_targets, read_target_file
from probequill.web import parse_http_url

app = typer.Typer(
    help="ProbeQuill — authorized network reconnaissance and security assessment.\n\n"
    "Only scan systems you own or have explicit written permission to test.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)

# ---------------------------------------------------------------------------------------------
# Shared option types
# ---------------------------------------------------------------------------------------------

AllowOpt = Annotated[
    list[str],
    typer.Option(
        "--allow",
        "-a",
        help="Authorized IP, CIDR, or hostname (repeatable). Defaults to the single target given.",
    ),
]
AuthorizedOpt = Annotated[
    bool,
    typer.Option("--authorized", help="Affirm you have explicit permission to test every target."),
]
ProfileOpt = Annotated[
    str | None,
    typer.Option(
        "--profile", "-P", help=f"Scan profile: {', '.join(PROFILES)} (or one from --config)."
    ),
]
ConfigOpt = Annotated[
    Path | None,
    typer.Option("--config", help="TOML config file (default: ./probequill.toml if present)."),
]
PortsOpt = Annotated[
    str | None,
    typer.Option(
        "--ports",
        "-p",
        help="Ports: top, web, top100, 22,80,443, 8000-8100, or 'all' with --full-ports.",
    ),
]
FullPortsOpt = Annotated[
    bool,
    typer.Option("--full-ports", help="Opt in to selections above 1024 ports (up to 1-65535)."),
]
TimeoutOpt = Annotated[
    float | None, typer.Option("--timeout", "-t", help="Per-connection timeout in seconds.")
]
WorkersOpt = Annotated[
    int | None, typer.Option("--workers", "-w", help="Max concurrent connections (1-64).")
]
RateOpt = Annotated[
    float | None, typer.Option("--rate", help="Max new connections per second (0 = unlimited).")
]
RetriesOpt = Annotated[
    int | None, typer.Option("--retries", help="Retries for timeouts/transient errors (0-5).")
]
OutDirOpt = Annotated[
    Path, typer.Option("--output-dir", "-o", help="Directory for reports and the audit log.")
]
FormatOpt = Annotated[
    str,
    typer.Option("--format", "-f", help=f"Report formats, comma-separated: {', '.join(FORMATS)}."),
]
NoReportOpt = Annotated[bool, typer.Option("--no-report", help="Do not write report files.")]
JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON to stdout.")]
QuietOpt = Annotated[bool, typer.Option("--quiet", "-q", help="Only print errors and file paths.")]
VerboseOpt = Annotated[bool, typer.Option("--verbose", "-v", help="Show extra detail.")]
FailOnOpt = Annotated[
    str | None,
    typer.Option(
        "--fail-on", help="Exit 4 if any finding is at or above this severity (CI gating)."
    ),
]
TargetsFileOpt = Annotated[
    Path | None,
    typer.Option("--targets-file", "-iL", help="File with one IP/CIDR/hostname per line."),
]
ExcludeOpt = Annotated[list[str], typer.Option("--exclude", help="IP, CIDR or host to skip.")]
MaxHostsOpt = Annotated[
    int, typer.Option("--max-hosts", min=1, max=1024, help="Upper bound on expanded hosts.")
]


@dataclass
class UI:
    json_mode: bool = False
    quiet: bool = False
    verbose: bool = False

    def __post_init__(self) -> None:
        self.out = Console(highlight=False, soft_wrap=False)
        self.err = Console(stderr=True, highlight=False)

    def info(self, message: str) -> None:
        if not (self.quiet or self.json_mode):
            self.err.print(message)

    def detail(self, message: str) -> None:
        if self.verbose and not self.json_mode:
            self.err.print(f"[dim]{message}[/dim]")

    def warn(self, message: str) -> None:
        if not self.json_mode:
            self.err.print(f"[yellow]Warning:[/yellow] {message}")

    def error(self, exc: BaseException) -> None:
        message = str(exc) or type(exc).__name__
        hint = getattr(exc, "hint", None)
        if self.json_mode:
            payload: dict[str, Any] = {"error": message, "type": type(exc).__name__}
            if hint:
                payload["hint"] = hint
            print(json.dumps(payload))
            return
        self.err.print(f"[bold red]Error:[/bold red] {message}")
        if hint:
            self.err.print(f"[cyan]Hint:[/cyan] {hint}")

    def emit_json(self, data: Any) -> None:
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


class RichProgress:
    """Adapter from the engine's Progress protocol to Rich progress bars on stderr."""

    def __init__(self, ui: UI) -> None:
        self.enabled = not (ui.json_mode or ui.quiet) and ui.err.is_terminal
        self.ui = ui
        self._progress: Progress | None = None
        self._task: TaskID | None = None

    def __enter__(self) -> RichProgress:
        if self.enabled:
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn("{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                console=self.ui.err,
                transient=True,
            )
            self._progress.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._progress is not None:
            self._progress.stop()

    def phase(self, name: str, total: int | None) -> None:
        self.ui.detail(f"Phase: {name} ({total} tasks)")
        if self._progress is None:
            return
        if self._task is not None:
            self._progress.update(self._task, visible=False)
        self._task = self._progress.add_task(name, total=total)

    def advance(self, amount: int = 1) -> None:
        if self._progress is not None and self._task is not None:
            self._progress.advance(self._task, amount)

    def log(self, message: str) -> None:
        self.ui.detail(message)


# ---------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------


def _guard(ui: UI, func: Any, *args: Any, **kwargs: Any) -> None:
    """Run a command body, mapping exceptions to messages and exit codes."""
    try:
        func(*args, **kwargs)
    except typer.Exit:
        raise
    except KeyboardInterrupt:
        ui.err.print("[yellow]Interrupted.[/yellow]")
        raise typer.Exit(ExitCode.INTERRUPTED) from None
    except ProbeQuillError as exc:
        ui.error(exc)
        raise typer.Exit(exc.exit_code) from None
    except (ValueError, json.JSONDecodeError) as exc:
        ui.error(exc)
        raise typer.Exit(ExitCode.USAGE_ERROR) from None
    except OSError as exc:
        ui.error(OSError(f"{type(exc).__name__}: {exc}"))
        raise typer.Exit(ExitCode.RUNTIME_ERROR) from None


def _formats(value: str) -> tuple[str, ...]:
    items = tuple(dict.fromkeys(v.strip().lower() for v in value.split(",") if v.strip()))
    if "all" in items:
        return FORMATS
    unknown = set(items) - set(FORMATS) - {"pdf"}
    if unknown or not items:
        raise UsageError(
            f"Unknown report format(s): {', '.join(sorted(unknown)) or '(none)'}",
            hint=f"Choose from: {', '.join(FORMATS)}, pdf, or 'all' (everything except pdf).",
        )
    return items


def _confirm_authorization(authorized: bool, targets: list[str], ui: UI) -> bool:
    if authorized:
        return True
    if not ui.json_mode and sys.stdin.isatty() and sys.stderr.isatty():
        ui.err.print(f"[bold]Targets:[/bold] {', '.join(targets)}")
        return typer.confirm(
            "Do you have explicit authorization to test these targets?", default=False, err=True
        )
    return False


def _resolve_allow(
    allow: list[str], config: dict[str, Any], targets: list[str], ui: UI
) -> list[str]:
    if allow:
        return allow
    from_config = config_allow(config)
    if from_config:
        ui.detail(f"Scope from config: {', '.join(from_config)}")
        return from_config
    if len(targets) == 1 and "/" not in targets[0]:
        ui.info(
            f"[dim]Scope: limited to the single target {targets[0]!r} "
            "(use --allow to authorize more).[/dim]"
        )
        return [targets[0]]
    raise ScopeError(
        "Multiple targets or CIDR ranges require an explicit --allow scope",
        hint="Example: --allow 192.168.56.0/24",
    )


def _fail_on(assessment: Assessment, threshold: str | None) -> bool:
    if threshold is None:
        return False
    if threshold not in SEVERITY_RANK:
        raise UsageError(f"--fail-on must be one of: {', '.join(SEVERITIES)}")
    limit = SEVERITY_RANK[threshold]
    return any(SEVERITY_RANK.get(f.severity, 9) <= limit for f in assessment.findings)


def _state_style(state: str) -> str:
    return {"open": "green", "closed": "dim", "up": "green"}.get(state, "yellow")


def _print_assessment(assessment: Assessment, ui: UI, paths: dict[str, Path]) -> None:
    if ui.json_mode:
        payload = assessment.to_dict()
        payload["report_files"] = {k: str(v) for k, v in paths.items()}
        ui.emit_json(payload)
        return
    if not ui.quiet:
        for host in assessment.hosts:
            if host.discovery:
                status = host.discovery
                ui.out.print(
                    f"[bold]{host.target}[/bold] ({host.address}) — "
                    f"[{_state_style(status.state)}]{status.state}[/] · {status.evidence}"
                )
            shown = [p for p in host.ports if p.state != "closed" or ui.verbose]
            if host.ports or host.udp:
                table = Table(title=f"{host.target} ({host.address})", title_justify="left")
                for column in ("Port", "State", "Service", "Product / version", "Evidence"):
                    table.add_column(column, overflow="fold")
                for port in shown:
                    svc = host.service_for(port.port)
                    product = " ".join(filter(None, (svc.product, svc.version))) if svc else ""
                    evidence = svc.evidence if svc else port.reason
                    table.add_row(
                        f"{port.port}/tcp",
                        f"[{_state_style(port.state)}]{port.state}[/]",
                        svc.display_name if svc else "",
                        product,
                        evidence[:90] if not ui.verbose else evidence,
                    )
                for udp in host.udp:
                    table.add_row(
                        f"{udp.port}/udp",
                        f"[{_state_style(udp.state)}]{udp.state}[/]",
                        udp.service or "",
                        "",
                        udp.evidence or udp.reason,
                    )
                closed = (
                    sum(1 for p in host.ports if p.state == "closed") + host.closed_ports_omitted
                )
                if closed and not ui.verbose:
                    table.caption = f"{closed} closed TCP port(s) not shown"
                ui.out.print(table)
            for http in host.http:
                if http.error:
                    ui.out.print(f"[yellow]HTTP {http.url}:[/yellow] {http.error}")
                else:
                    title = f" — “{http.title}”" if http.title else ""
                    hops = f" → {http.final_url} ({http.final_status})" if http.redirects else ""
                    ui.out.print(f"HTTP {http.url} → {http.status}{title}{hops}")
                    if http.redirect_blocked:
                        ui.out.print(
                            f"  [yellow]redirect not followed:[/yellow] {http.redirect_blocked}"
                        )
            for tls in host.tls:
                if tls.error and tls.subject is None:
                    ui.out.print(f"[yellow]TLS {host.address}:{tls.port}:[/yellow] {tls.error}")
                else:
                    ui.out.print(
                        f"TLS {host.address}:{tls.port} {tls.protocol} · trusted chain "
                        f"{tls.chain_trusted} · hostname match {tls.hostname_match} · expires in "
                        f"{tls.days_remaining} days · {tls.key_type} {tls.key_bits}-bit"
                    )
            for note in host.notes:
                ui.warn(note)
        if assessment.findings:
            table = Table(title="Findings", title_justify="left")
            for column in ("Severity", "Category", "Finding", "Asset"):
                table.add_column(column, overflow="fold")
            colors = {
                "critical": "bold red",
                "high": "red",
                "medium": "yellow",
                "low": "cyan",
                "informational": "dim",
            }
            for finding in assessment.findings:
                asset = finding.asset + (f":{finding.port}" if finding.port else "")
                table.add_row(
                    f"[{colors.get(finding.severity, '')}]{finding.severity}[/]",
                    finding.category,
                    finding.title,
                    asset,
                )
            ui.out.print(table)
        stats = assessment.stats
        counts = severity_counts(assessment.findings)
        rate = f" ({stats.attempts_per_second}/s)" if stats.attempts_per_second else ""
        ui.out.print(
            f"[bold]Summary:[/bold] {len(assessment.hosts)} host(s); TCP {stats.tcp_attempts} "
            f"attempt(s){rate}: {stats.tcp_open} open, {stats.tcp_closed} closed, "
            f"{stats.tcp_unknown} unknown ({stats.tcp_timeouts} timeouts, {stats.tcp_retries} "
            f"retries); findings: "
            + ", ".join(f"{k} {v}" for k, v in counts.items() if v)
            + ("none" if not assessment.findings else "")
            + f"; {assessment.duration_seconds}s."
        )
    for kind, path in paths.items():
        # soft_wrap: never split a path across lines (scripts parse these).
        ui.out.print(f"[green]{kind.upper().replace('_', ' ')}:[/green] {path}", soft_wrap=True)


def _save_and_report(
    assessment: Assessment,
    ui: UI,
    output_dir: Path,
    formats: tuple[str, ...],
    no_report: bool,
    fail_on: str | None,
    target_label: str,
) -> None:
    paths: dict[str, Path] = {}
    if not no_report:
        paths = write_formats(assessment.to_dict(), output_dir, formats)
    event = "interrupted" if assessment.status == "interrupted" else "completed"
    record(
        output_dir,
        event,
        target_label,
        {
            "hosts": len(assessment.hosts),
            "findings": len(assessment.findings),
            "stats": assessment.stats.to_dict(),
            "reports": {k: str(v) for k, v in paths.items()},
        },
        run_id=assessment.run_id,
    )
    _print_assessment(assessment, ui, paths)
    if assessment.status == "interrupted":
        ui.err.print("[yellow]Scan interrupted — partial results were saved.[/yellow]")
        raise typer.Exit(ExitCode.INTERRUPTED)
    if _fail_on(assessment, fail_on):
        raise typer.Exit(ExitCode.FINDINGS_THRESHOLD)


@dataclass
class Common:
    allow: list[str]
    authorized: bool
    profile: str | None
    config: Path | None
    output_dir: Path
    formats: str
    no_report: bool
    fail_on: str | None


def _scan_flow(
    command: str,
    targets: list[str],
    common: Common,
    ui: UI,
    overrides: dict[str, Any],
    base: ScanOptions,
    targets_file: Path | None = None,
    exclude: list[str] | None = None,
    max_hosts: int = 256,
) -> None:
    config = load_config(common.config)
    opts = resolve_options(common.profile, config, overrides, base)
    formats = _formats(common.formats)
    # Validate port selections before touching DNS or the network.
    parse_ports(opts.ports, max_ports=MAX_EXTENDED_PORTS if opts.full_ports else MAX_PORTS)
    if opts.udp_ports:
        parse_ports(opts.udp_ports, max_ports=128)
    requested = list(targets or [])
    if targets_file is not None:
        requested.extend(read_target_file(targets_file))
    if not requested:
        raise UsageError("Supply at least one target or --targets-file")
    allow = _resolve_allow(common.allow, config, requested, ui)
    authorized = _confirm_authorization(common.authorized, requested, ui)
    scope = Scope(allow, authorized)
    endpoints = expand_targets(requested, scope, max_hosts=max_hosts, exclude=exclude or [])
    if opts.full_ports and len(endpoints) > 16:
        raise UsageError("Full-port mode is limited to 16 hosts per run")
    ctx = ScanContext(
        scope=scope,
        timeout=opts.timeout,
        retries=opts.retries,
        rate=opts.rate,
        max_response_bytes=opts.max_response_bytes,
    )
    label = ",".join(requested)[:200]
    run_info = {
        "command": command,
        "allow": allow,
        "targets": requested,
        "pinned": scope.pinned,
        "options": {k: v for k, v in vars(opts).items()},
    }
    parts = [f"{len(endpoints)} host(s)"]
    if opts.discover:
        parts.append(f"discovery via TCP {opts.discovery_ports}")
    if opts.tcp_scan:
        parts.append(f"TCP [bold]{opts.ports}[/bold]")
    if opts.udp_ports:
        parts.append(f"UDP [bold]{opts.udp_ports}[/bold]")
    parts += [
        f"{opts.workers} workers",
        f"{opts.rate:g} conn/s" if opts.rate else "unlimited rate",
        f"timeout {opts.timeout}s",
    ]
    ui.info(f"[cyan]{command}[/cyan]: " + " · ".join(parts))
    for endpoint in endpoints:
        if endpoint.host != endpoint.address:
            ui.detail(f"Pinned {endpoint.host} -> {endpoint.address}")
    run_id = uuid.uuid4().hex[:12]
    record(common.output_dir, "started", label, run_info, run_id=run_id)
    with RichProgress(ui) as progress:
        assessment = run_assessment(
            command, requested, endpoints, opts, ctx, allow, progress, run_id=run_id
        )
    _save_and_report(
        assessment, ui, common.output_dir, formats, common.no_report, common.fail_on, label
    )


def _overrides(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}


# ---------------------------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------------------------


def _version_callback(value: bool) -> None:
    if value:
        print(f"ProbeQuill {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the ProbeQuill version and exit.",
        ),
    ] = False,
) -> None:
    """ProbeQuill — authorized network reconnaissance and security assessment."""


@app.command()
def scan(
    targets: Annotated[
        list[str] | None, typer.Argument(help="Hostname, IP, or CIDR (repeatable).")
    ] = None,
    ports: PortsOpt = None,
    full_ports: FullPortsOpt = False,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    profile: ProfileOpt = None,
    config: ConfigOpt = None,
    timeout: TimeoutOpt = None,
    workers: WorkersOpt = None,
    rate: RateOpt = None,
    retries: RetriesOpt = None,
    with_services: Annotated[
        bool,
        typer.Option(
            "--services", "--with-services", "-sV", help="Identify services on open ports."
        ),
    ] = False,
    discover: Annotated[bool, typer.Option("--discover", help="Run host discovery first.")] = False,
    show_closed: Annotated[
        bool, typer.Option("--show-closed", help="Keep closed ports in large reports.")
    ] = False,
    targets_file: TargetsFileOpt = None,
    exclude: ExcludeOpt = [],
    max_hosts: MaxHostsOpt = 256,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    fail_on: FailOnOpt = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """TCP connect scan of authorized hosts (open / closed / unknown, with evidence)."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, profile, config, output_dir, fmt, no_report, fail_on)
    overrides = _overrides(
        ports=ports,
        full_ports=full_ports or None,
        timeout=timeout,
        workers=workers,
        rate=rate,
        retries=retries,
        services=with_services or None,
        discover=discover or None,
        show_closed=show_closed or None,
    )
    _guard(
        ui,
        _scan_flow,
        "scan",
        targets or [],
        common,
        ui,
        overrides,
        ScanOptions(),
        targets_file,
        exclude,
        max_hosts,
    )


@app.command()
def discover(
    targets: Annotated[list[str] | None, typer.Argument(help="IP, hostname, or CIDR.")] = None,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    discovery_ports: Annotated[
        str | None, typer.Option("--discovery-ports", help="TCP ports used to detect live hosts.")
    ] = None,
    timeout: TimeoutOpt = None,
    workers: WorkersOpt = None,
    rate: RateOpt = None,
    retries: RetriesOpt = None,
    config: ConfigOpt = None,
    targets_file: TargetsFileOpt = None,
    exclude: ExcludeOpt = [],
    max_hosts: MaxHostsOpt = 256,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Find live hosts with unprivileged TCP probes (silence = unknown, never 'down')."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, None, config, output_dir, fmt, no_report, None)
    overrides = _overrides(
        discovery_ports=discovery_ports,
        timeout=timeout,
        workers=workers,
        rate=rate,
        retries=retries,
    )
    base = ScanOptions(discover=True, tcp_scan=False, timeout=0.8)
    _guard(
        ui,
        _scan_flow,
        "discover",
        targets or [],
        common,
        ui,
        overrides,
        base,
        targets_file,
        exclude,
        max_hosts,
    )


@app.command("map")
def map_command(
    targets: Annotated[list[str] | None, typer.Argument(help="IP, hostname or CIDR.")] = None,
    ports: PortsOpt = None,
    full_ports: FullPortsOpt = False,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    profile: ProfileOpt = "quick",
    config: ConfigOpt = None,
    service_version: Annotated[
        bool,
        typer.Option(
            "--service-version",
            "-sV",
            "--version",
            help="Identify services (--version is a deprecated alias).",
        ),
    ] = False,
    udp_ports: Annotated[
        str | None, typer.Option("--udp-ports", help="UDP ports to probe (max 128).")
    ] = None,
    udp_all_probes: Annotated[
        bool, typer.Option("--udp-all-probes", help="Try every UDP payload on each UDP port.")
    ] = False,
    no_discover: Annotated[
        bool, typer.Option("--no-discover", "-Pn", help="Skip host discovery.")
    ] = False,
    discover_flag: Annotated[bool, typer.Option("--discover", hidden=True)] = False,
    only_responsive: Annotated[
        bool,
        typer.Option("--only-responsive", help="Port-scan only hosts that answered discovery."),
    ] = False,
    timeout: TimeoutOpt = None,
    workers: WorkersOpt = None,
    rate: RateOpt = None,
    retries: RetriesOpt = None,
    targets_file: TargetsFileOpt = None,
    exclude: ExcludeOpt = [],
    max_hosts: MaxHostsOpt = 256,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    fail_on: FailOnOpt = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Map a network: discovery, then TCP ports, optional services and UDP."""
    ui = UI(json_out, quiet, verbose)
    chosen = "custom" if profile == "custom" else profile
    common = Common(
        allow,
        authorized,
        None if chosen == "custom" else chosen,
        config,
        output_dir,
        fmt,
        no_report,
        fail_on,
    )
    overrides = _overrides(
        ports=ports,
        full_ports=full_ports or None,
        timeout=timeout,
        workers=workers,
        rate=rate,
        retries=retries,
        services=service_version or None,
        udp_ports=udp_ports,
        udp_all_probes=udp_all_probes or None,
        discover=not no_discover,
        only_responsive=only_responsive or None,
    )
    _guard(
        ui,
        _scan_flow,
        "map",
        targets or [],
        common,
        ui,
        overrides,
        ScanOptions(),
        targets_file,
        exclude,
        max_hosts,
    )


@app.command()
def services(
    target: Annotated[list[str], typer.Argument(help="Authorized host(s).")],
    ports: PortsOpt = None,
    full_ports: FullPortsOpt = False,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    profile: ProfileOpt = None,
    config: ConfigOpt = None,
    timeout: TimeoutOpt = None,
    workers: WorkersOpt = None,
    rate: RateOpt = None,
    retries: RetriesOpt = None,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    fail_on: FailOnOpt = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Scan ports and identify services from protocol evidence (never port numbers)."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, profile, config, output_dir, fmt, no_report, fail_on)
    overrides = _overrides(
        ports=ports,
        full_ports=full_ports or None,
        timeout=timeout,
        workers=workers,
        rate=rate,
        retries=retries,
    )
    _guard(ui, _scan_flow, "services", target, common, ui, overrides, ScanOptions(services=True))


# v0.2 name kept as an alias.
app.command("fingerprint", help="Alias of 'services'.")(services)


@app.command()
def assess(
    targets: Annotated[list[str] | None, typer.Argument(help="Authorized host(s) or CIDR.")] = None,
    ports: PortsOpt = None,
    full_ports: FullPortsOpt = False,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    profile: ProfileOpt = None,
    config: ConfigOpt = None,
    udp_ports: Annotated[
        str | None, typer.Option("--udp-ports", help="Also probe these UDP ports.")
    ] = None,
    udp_all_probes: Annotated[
        bool,
        typer.Option(
            "--udp-all-probes", help="Try every UDP payload (DNS, NTP, empty) on each port."
        ),
    ] = False,
    discover: Annotated[bool, typer.Option("--discover", help="Run host discovery first.")] = False,
    no_legacy_tls: Annotated[
        bool, typer.Option("--no-legacy-tls", help="Skip TLS 1.0/1.1 acceptance tests.")
    ] = False,
    no_follow: Annotated[
        bool, typer.Option("--no-follow", help="Do not follow HTTP redirects.")
    ] = False,
    timeout: TimeoutOpt = None,
    workers: WorkersOpt = None,
    rate: RateOpt = None,
    retries: RetriesOpt = None,
    targets_file: TargetsFileOpt = None,
    exclude: ExcludeOpt = [],
    max_hosts: MaxHostsOpt = 64,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    fail_on: FailOnOpt = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Full assessment: ports, services, HTTP and TLS checks, findings, and reports."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, profile, config, output_dir, fmt, no_report, fail_on)
    overrides = _overrides(
        ports=ports,
        full_ports=full_ports or None,
        timeout=timeout,
        workers=workers,
        rate=rate,
        retries=retries,
        udp_ports=udp_ports,
        udp_all_probes=udp_all_probes or None,
        discover=discover or None,
        check_legacy_tls=False if no_legacy_tls else None,
        follow_redirects=False if no_follow else None,
    )
    base = ScanOptions(services=True, web=True, tls=True)
    _guard(
        ui,
        _scan_flow,
        "assess",
        targets or [],
        common,
        ui,
        overrides,
        base,
        targets_file,
        exclude,
        max_hosts,
    )


@app.command("udp")
def udp_command(
    target: Annotated[str, typer.Argument(help="Authorized hostname or IP.")],
    ports: PortsOpt = None,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    all_probes: Annotated[
        bool,
        typer.Option("--all-probes", help="Try every UDP payload (DNS, NTP, empty) on each port."),
    ] = False,
    timeout: TimeoutOpt = None,
    retries: RetriesOpt = None,
    config: ConfigOpt = None,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Cautious UDP probes (DNS, NTP, empty datagram). Silence = open|filtered."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, None, config, output_dir, fmt, no_report, None)
    overrides = _overrides(
        udp_ports=ports or "53,123",
        timeout=timeout,
        retries=retries,
        udp_all_probes=all_probes or None,
    )
    base = ScanOptions(tcp_scan=False, timeout=1.0, rate=50)
    _guard(ui, _scan_flow, "udp", [target], common, ui, overrides, base)


def _web_flow(url: str, common: Common, ui: UI, overrides: dict[str, Any]) -> None:
    config = load_config(common.config)
    opts = resolve_options(common.profile, config, overrides, ScanOptions(web=True, tls=True))
    scheme, host, port, path = parse_http_url(url)
    allow = _resolve_allow(common.allow, config, [host], ui)
    scope = Scope(allow, _confirm_authorization(common.authorized, [url], ui))
    endpoint = scope.resolve(host)
    ctx = ScanContext(
        scope=scope,
        timeout=opts.timeout,
        retries=opts.retries,
        rate=opts.rate,
        max_response_bytes=opts.max_response_bytes,
    )
    run_id = uuid.uuid4().hex[:12]
    record(
        common.output_dir,
        "started",
        url,
        {"command": "web", "allow": allow, "pinned": scope.pinned},
        run_id,
    )
    assessment = run_web(url, endpoint, scheme, port, path, opts, ctx, allow, run_id)
    _save_and_report(
        assessment,
        ui,
        common.output_dir,
        _formats(common.formats),
        common.no_report,
        common.fail_on,
        url,
    )


@app.command("web")
def web_command(
    url: Annotated[str, typer.Argument(help="http:// or https:// URL (no credentials/queries).")],
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    no_follow: Annotated[
        bool, typer.Option("--no-follow", help="Do not follow redirects.")
    ] = False,
    max_redirects: Annotated[int | None, typer.Option("--max-redirects", min=0, max=10)] = None,
    no_tls: Annotated[bool, typer.Option("--no-tls", help="Skip TLS certificate checks.")] = False,
    timeout: TimeoutOpt = None,
    config: ConfigOpt = None,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    fail_on: FailOnOpt = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Inspect one URL: status, title, headers, cookies, redirects (scope-checked), TLS."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, None, config, output_dir, fmt, no_report, fail_on)
    overrides = _overrides(
        timeout=timeout,
        follow_redirects=False if no_follow else None,
        max_redirects=max_redirects,
        tls=False if no_tls else None,
    )
    _guard(ui, _web_flow, url, common, ui, overrides)


def _split_host_port(value: str, default: int) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default
    if value.count(":") == 1:
        host, port = value.split(":")
        if not port.isdigit():
            raise UsageError(f"Invalid port in {value!r}")
        return host, int(port)
    return value, default


def _tls_flow(target: str, port: int, common: Common, ui: UI, overrides: dict[str, Any]) -> None:
    config = load_config(common.config)
    opts = resolve_options(None, config, overrides, ScanOptions(tls=True))
    host, port = _split_host_port(target, port)
    if not 1 <= port <= 65535:
        raise UsageError("Port must be 1-65535")
    normalize_host(host)
    allow = _resolve_allow(common.allow, config, [host], ui)
    scope = Scope(allow, _confirm_authorization(common.authorized, [f"{host}:{port}"], ui))
    endpoint = scope.resolve(host)
    ctx = ScanContext(scope=scope, timeout=opts.timeout, retries=opts.retries)
    run_id = uuid.uuid4().hex[:12]
    record(
        common.output_dir,
        "started",
        f"{host}:{port}",
        {"command": "tls", "allow": allow, "pinned": scope.pinned},
        run_id,
    )
    assessment = run_tls(endpoint, port, opts, ctx, allow, run_id)
    _save_and_report(
        assessment,
        ui,
        common.output_dir,
        _formats(common.formats),
        common.no_report,
        common.fail_on,
        f"{host}:{port}",
    )


@app.command("tls")
def tls_command(
    target: Annotated[str, typer.Argument(help="host, host:port, or [ipv6]:port")],
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 443,
    allow: AllowOpt = [],
    authorized: AuthorizedOpt = False,
    no_legacy_tls: Annotated[
        bool, typer.Option("--no-legacy-tls", help="Skip TLS 1.0/1.1 tests.")
    ] = False,
    timeout: TimeoutOpt = None,
    config: ConfigOpt = None,
    output_dir: OutDirOpt = Path("reports"),
    fmt: FormatOpt = "json,html",
    no_report: NoReportOpt = False,
    fail_on: FailOnOpt = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Inspect a TLS endpoint: chain trust, hostname, expiry, key, protocol versions."""
    ui = UI(json_out, quiet, verbose)
    common = Common(allow, authorized, None, config, output_dir, fmt, no_report, fail_on)
    overrides = _overrides(timeout=timeout, check_legacy_tls=False if no_legacy_tls else None)
    _guard(ui, _tls_flow, target, port, common, ui, overrides)


@app.command()
def report(
    source: Annotated[Path, typer.Argument(help="Saved ProbeQuill JSON report (any version).")],
    fmt: FormatOpt = "html",
    out: Annotated[Path | None, typer.Option("--out", help="Output file (single format).")] = None,
    output_dir: Annotated[Path | None, typer.Option("--output-dir", "-o")] = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
) -> None:
    """Re-render a saved JSON report as HTML, CSV, XML, or upgraded JSON."""
    ui = UI(json_out, quiet)

    def body() -> None:
        paths = regenerate(source, list(_formats(fmt)), output_dir, out)
        if json_out:
            ui.emit_json({k: str(v) for k, v in paths.items()})
        else:
            for kind, path in paths.items():
                ui.out.print(f"[green]Created {kind}:[/green] {path}", soft_wrap=True)

    _guard(ui, body)


@app.command("export", hidden=True)
def export_command(
    source: Annotated[Path, typer.Argument()],
    fmt: Annotated[str, typer.Option("--format", "-f", help="xml or csv")] = "xml",
    out: Annotated[Path | None, typer.Option("--out")] = None,
) -> None:
    """(v0.2 compatibility) Export a report to XML or CSV. Prefer 'report --format'."""
    ui = UI()

    def body() -> None:
        destination = out or source.with_suffix("." + fmt)
        export_report(source, destination, fmt)
        ui.out.print(f"[green]Exported[/green] {destination}")

    _guard(ui, body)


def _print_compare(result: dict[str, Any], ui: UI) -> None:
    summary = result["summary"]
    ui.out.print(
        "[bold]Comparison[/bold] "
        f"{result['before'].get('run_id')} ({result['before'].get('started_at')}) → "
        f"{result['after'].get('run_id')} ({result['after'].get('started_at')})"
    )
    table = Table(show_header=True)
    table.add_column("Change")
    table.add_column("Details", overflow="fold")
    for item in result["ports"]["opened"]:
        table.add_row("[red]port opened[/red]", f"{item['address']} {item['port']}/tcp")
    for item in result["ports"]["no_longer_open"]:
        table.add_row(
            "[green]port no longer open[/green]",
            f"{item['address']} {item['port']}/tcp (now {item['now']})",
        )
    for item in result["ports"]["not_rechecked"]:
        table.add_row("[dim]not re-checked[/dim]", f"{item['address']} {item['port']}/tcp")
    for item in result["services"]["changed"]:
        table.add_row(
            "[yellow]service changed[/yellow]",
            f"{item['address']}:{item['port']} {item['before']} → {item['after']}",
        )
    for item in result["findings"]["new"]:
        table.add_row(
            "[red]new finding[/red]",
            f"[{item['severity']}] {item['title']} — {item['asset']}:{item['port'] or ''}",
        )
    for item in result["findings"]["resolved"]:
        table.add_row(
            "[green]resolved finding[/green]",
            f"[{item['severity']}] {item['title']} — {item['asset']}:{item['port'] or ''}",
        )
    for item in result["findings"]["changed"]:
        table.add_row(
            "[yellow]finding changed[/yellow]",
            f"{item['title']}: {item['before']} → {item['after']}",
        )
    for item in result["findings"]["unverified"]:
        table.add_row("[dim]finding not re-checked[/dim]", f"{item['title']} — {item['asset']}")
    for address in result["hosts"]["new"]:
        table.add_row("[red]new host[/red]", address)
    for address in result["hosts"]["missing"]:
        table.add_row("[dim]host not in newer scan[/dim]", address)
    if table.row_count:
        ui.out.print(table)
    else:
        ui.out.print("No differences.")
    ui.out.print(", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in summary.items()))


@app.command()
def compare(
    before: Annotated[Path, typer.Argument(help="Older JSON report.")],
    after: Annotated[Path, typer.Argument(help="Newer JSON report.")],
    out: Annotated[Path | None, typer.Option("--out", help="Write the diff as JSON.")] = None,
    json_out: JsonOpt = False,
    quiet: QuietOpt = False,
) -> None:
    """Compare two reports: ports, services, findings (new / resolved / changed)."""
    ui = UI(json_out, quiet)

    def body() -> None:
        result = compare_files(before, after)
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2), encoding="utf-8")
        if json_out:
            ui.emit_json(result)
        else:
            _print_compare(result, ui)
            if out:
                ui.out.print(f"[green]JSON:[/green] {out}")

    _guard(ui, body)


app.command("diff", hidden=True, help="Alias of 'compare'.")(compare)


@app.command("import-nmap")
def import_nmap_command(
    source: Annotated[Path, typer.Argument(help="Existing 'nmap -oX' XML file.")],
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Write a ProbeQuill JSON report (usable with report/compare)."),
    ] = None,
    json_out: JsonOpt = False,
) -> None:
    """Convert an existing Nmap XML file to a ProbeQuill report. Sends no packets."""
    ui = UI(json_out)

    def body() -> None:
        if not source.is_file():
            raise UsageError(f"File not found: {source}")
        data = import_nmap_xml(source)
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if json_out:
            ui.emit_json(data)
            return
        ui.out.print(f"Parsed {data['host_count']} hosts from Nmap XML")
        for host in data["hosts"]:
            opened = [f"{p['port']}/tcp" for p in host["ports"] if p["state"] == "open"]
            opened += [f"{p['port']}/udp" for p in host["udp"] if p["state"] == "open"]
            ui.out.print(f"{host['address']}: {', '.join(opened) or 'no open ports recorded'}")
        if out:
            ui.out.print(f"[green]JSON:[/green] {out}")

    _guard(ui, body)


@app.command()
def profiles(config: ConfigOpt = None, json_out: JsonOpt = False) -> None:
    """List built-in and configured scan profiles."""
    ui = UI(json_out)

    def body() -> None:
        loaded = load_config(config)
        rows = {
            name: {
                **ScanOptions().__dict__,
                **PROFILES.get(name, {}),
                **loaded.get("profiles", {}).get(name, {}),
            }
            for name in profile_names(loaded)
        }
        if json_out:
            ui.emit_json(rows)
            return
        table = Table(title="Scan profiles")
        for column in (
            "Profile",
            "Ports",
            "Workers",
            "Rate/s",
            "Timeout",
            "Retries",
            "Description",
        ):
            table.add_column(column, overflow="fold")
        for name, values in rows.items():
            table.add_row(
                name,
                str(values["ports"]),
                str(values["workers"]),
                str(values["rate"]),
                str(values["timeout"]),
                str(values["retries"]),
                PROFILE_DESCRIPTIONS.get(name, "from config file"),
            )
        ui.out.print(table)

    _guard(ui, body)


def _doctor_checks(output_dir: Path) -> list[tuple[str, bool, str]]:
    from importlib.metadata import PackageNotFoundError, version

    checks: list[tuple[str, bool, str]] = []
    py_ok = sys.version_info >= (3, 11)
    checks.append(("Python >= 3.11", py_ok, platform.python_version()))
    found: list[str] = []
    missing: list[str] = []
    for package in ("typer", "rich", "cryptography"):
        try:
            found.append(f"{package} {version(package)}")
        except PackageNotFoundError:
            missing.append(package)
    checks.append(
        (
            "Dependencies",
            not missing,
            ", ".join(found) + (f"; MISSING: {', '.join(missing)}" if missing else ""),
        )
    )
    checks.append(("OpenSSL", True, ssl.OPENSSL_VERSION))
    try:
        legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            legacy.minimum_version = ssl.TLSVersion.TLSv1
        legacy.set_ciphers("ALL:@SECLEVEL=0")
        checks.append(("Legacy TLS test support", True, "client can be configured for TLS 1.0"))
    except (ValueError, ssl.SSLError) as exc:
        checks.append(("Legacy TLS test support", False, f"unavailable: {exc}"))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            with socket.create_connection(server.getsockname(), timeout=2):
                pass
        checks.append(("IPv4 loopback TCP", True, "connect to 127.0.0.1 works"))
    except OSError as exc:
        checks.append(("IPv4 loopback TCP", False, str(exc)))
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server:
            server.bind(("::1", 0))
            server.listen(1)
            with socket.create_connection(server.getsockname()[:2], timeout=2):
                pass
        checks.append(("IPv6 loopback TCP", True, "connect to ::1 works"))
    except OSError as exc:
        checks.append(
            (
                "IPv6 loopback TCP",
                False,
                f"unavailable ({exc.strerror or exc}); IPv6 targets cannot be scanned from here",
            )
        )
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        probe = output_dir / ".probequill-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        checks.append(("Report directory writable", True, str(output_dir.resolve())))
    except OSError as exc:
        checks.append(("Report directory writable", False, str(exc)))
    proxies = [
        k for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy") if os.environ.get(k)
    ]
    checks.append(
        (
            "Proxy variables",
            True,
            "set but ignored: ProbeQuill always connects directly to the pinned IP"
            if proxies
            else "none set",
        )
    )
    nmap = shutil.which("nmap")
    checks.append(
        ("Nmap (optional)", True, nmap or "not installed (only needed for comparison/validation)")
    )
    return checks


@app.command()
def doctor(
    output_dir: OutDirOpt = Path("reports"),
    json_out: JsonOpt = False,
) -> None:
    """Check the installation and the local environment."""
    ui = UI(json_out)
    checks = _doctor_checks(output_dir)
    if json_out:
        ui.emit_json(
            {
                "version": __version__,
                "checks": [{"check": n, "ok": ok, "detail": d} for n, ok, d in checks],
            }
        )
    else:
        ui.out.print(
            f"[bold]ProbeQuill {__version__}[/bold] on {platform.system()} "
            f"{platform.release()} ({platform.machine()})"
        )
        table = Table(show_header=True)
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for name, ok, detail in checks:
            table.add_row(name, "[green]OK[/green]" if ok else "[yellow]WARN[/yellow]", detail)
        ui.out.print(table)
        ui.out.print(
            "Commands: scan, discover, map, services, assess, udp, web, tls, report, "
            "compare, import-nmap, profiles, doctor. Run 'probequill COMMAND --help'."
        )
    critical = [
        name
        for name, ok, _ in checks
        if not ok and name in ("Python >= 3.11", "IPv4 loopback TCP", "Report directory writable")
    ]
    if critical:
        raise typer.Exit(ExitCode.RUNTIME_ERROR)


@app.command()
def lab(
    base_port: Annotated[
        int,
        typer.Option(
            "--base-port", min=1024, max=65000, help="First of 7 consecutive loopback ports."
        ),
    ] = 18080,
    duration: Annotated[
        float, typer.Option("--duration", help="Seconds to run (0 = until Ctrl+C).")
    ] = 0,
) -> None:
    """Start the local practice lab (emulated, misconfigured services on 127.0.0.1 only)."""
    import time

    from probequill.lab import Lab

    ui = UI()

    def body() -> None:
        instance = Lab(base_port).start()
        try:
            table = Table(title="ProbeQuill lab (127.0.0.1 only — emulators, not real servers)")
            table.add_column("Service")
            table.add_column("Port")
            for name, port in instance.ports.items():
                proto = "udp" if "udp" in name else "tcp"
                table.add_row(name.replace("_", " "), f"{port}/{proto}")
            ui.out.print(table)
            last = base_port + 6
            ui.out.print(
                f"Try: probequill assess 127.0.0.1 -p {base_port}-{base_port + 5} "
                f"--udp-ports {last} --udp-all-probes --authorized"
            )
            ui.out.print("Press Ctrl+C to stop." if not duration else f"Running {duration}s.")
            deadline = time.monotonic() + duration if duration else None
            while deadline is None or time.monotonic() < deadline:
                time.sleep(0.2)
        finally:
            instance.stop()
            ui.err.print("Lab stopped.")

    _guard(ui, body)


@app.command("pcap")
def pcap_command(
    capture: Annotated[Path, typer.Argument(help="pcap or pcapng file.")],
    display_filter: Annotated[
        str, typer.Option("--filter", "-Y", help="Display filter, e.g. 'dns || tcp.port == 80'.")
    ] = "",
    packets: Annotated[int, typer.Option("--packets", "-n", help="Packets to list.")] = 0,
    json_out: JsonOpt = False,
) -> None:
    """Analyze a saved capture: protocols, conversations and suspicious patterns. Sends nothing."""
    from dataclasses import asdict
    from itertools import islice

    from probequill.packets.analysis import analyze
    from probequill.packets.dissect import dissect
    from probequill.packets.filters import compile_filter
    from probequill.packets.pcapio import CaptureNotes, read_capture

    ui = UI(json_mode=json_out)

    def body() -> None:
        if not capture.is_file():
            raise UsageError(f"Capture not found: {capture}")
        matches = compile_filter(display_filter)
        notes = CaptureNotes()
        decoded = [
            p for p in map(dissect, islice(read_capture(capture, notes), 1_000_000)) if matches(p)
        ]
        report = analyze(decoded)
        if json_out:
            ui.emit_json(
                {
                    "packets": report.packets,
                    "bytes": report.bytes,
                    "duration_seconds": round(report.duration, 6),
                    "malformed": report.malformed,
                    "protocols": dict(report.protocols),
                    "conversations": [asdict(c) for c in report.conversations],
                    "observations": [asdict(o) for o in report.observations],
                    "notes": notes.messages,
                }
            )
            return
        for p in decoded[:packets]:
            ui.out.print(
                f"{p.packet.number:>6} {p.source} > {p.destination} {p.protocol} {p.info}",
                markup=False,
            )
        ui.out.print(f"{report.packets} packets, {report.bytes} bytes, {report.duration:.1f} s")
        ui.out.print(", ".join(f"{k} {n}" for k, n in report.protocols.most_common()))
        for o in report.observations:
            ui.out.print(
                f"{o.severity} ({o.certainty}): {o.title}: {o.source} > {o.destination}. "
                f"{o.evidence}",
                markup=False,
            )
        for message in notes.messages:
            ui.warn(message)

    _guard(ui, body)


@app.command("dns")
def dns_command(
    domain: Annotated[str, typer.Argument(help="Domain name.")],
    server: Annotated[
        str | None, typer.Option("--server", help="Resolver IP (default: system resolver).")
    ] = None,
    json_out: JsonOpt = False,
) -> None:
    """List a domain's DNS records and note missing mail and CA protections."""
    from probequill.dnstool import analyze_domain

    ui = UI(json_mode=json_out)

    def body() -> None:
        report = analyze_domain(domain, server)
        rows = [(r.type_name, r.data, r.ttl) for found in report.records.values() for r in found]
        if json_out:
            ui.emit_json(
                {
                    "name": report.name,
                    "server": report.server,
                    "records": [{"type": t, "data": d, "ttl": ttl} for t, d, ttl in rows],
                    "errors": report.errors,
                    "notes": [vars(n) for n in report.notes],
                }
            )
            return
        for kind, value, ttl in rows:
            ui.out.print(f"{kind:<6} {ttl:>6}  {value}", markup=False)
        for note in report.notes:
            ui.out.print(f"{note.severity}: {note.title} [{note.evidence}]", markup=False)

    _guard(ui, body)


@app.command("gui")
def gui_command() -> None:
    """Open the desktop application."""
    try:
        from probequill.gui.main import main as start
    except ImportError as exc:
        UI().error(
            UsageError(
                f"Desktop support is not installed ({exc.name})",
                hint="pip install 'probequill[desktop]'",
            )
        )
        raise typer.Exit(ExitCode.USAGE_ERROR) from None
    raise typer.Exit(start([]))


def run() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    run()
