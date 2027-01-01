"""Scan workspace: target form, authorization gate, and linked host/port/finding tables.

The same class drives real scans and sandbox scans. The difference is the ``lab`` argument: with a
lab network the engine is given a transport that cannot reach real systems.
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from probequill import assistant
from probequill.audit import record as audit
from probequill.config import PROFILE_DESCRIPTIONS, ScanOptions, resolve_options
from probequill.engine import run_assessment
from probequill.errors import ProbeQuillError, UsageError
from probequill.gui import theme
from probequill.gui.widgets import Column, EngineProgress, Job, RecordTable, button, label, row
from probequill.interfaces import local_network
from probequill.models import SEVERITY_RANK
from probequill.net import ScanContext
from probequill.scanner import MAX_EXTENDED_PORTS, MAX_PORTS, parse_ports
from probequill.scope import Scope
from probequill.targets import expand_targets

if TYPE_CHECKING:
    from probequill.gui.main import MainWindow
    from probequill.sandbox.network import LabNetwork

Record = dict[str, Any]
STATE_COLORS = {"open": "good", "up": "good", "closed": "muted", "unreachable": "medium"}
MODES = ("Full assessment", "Ports and services", "Host discovery")


def split_targets(text: str) -> list[str]:
    return [t for t in text.replace(",", " ").split() if t]


def address_key(address: str) -> tuple[int, int]:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return (9, 0)
    return (ip.version, int(ip))


class AuthorizationDialog(QDialog):
    """States exactly what will be contacted and requires an explicit confirmation."""

    def __init__(self, parent: QWidget, scope: list[str], count: int, summary: str) -> None:
        super().__init__(parent)
        self.setWindowTitle("Confirm authorization")
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addWidget(label("This scan sends traffic to real systems.", "heading"))
        form = QFormLayout()
        form.addRow("Scope", label(", ".join(scope), wrap=True))
        form.addRow("Addresses", label(str(count)))
        form.addRow("Traffic", label(summary, wrap=True))
        layout.addLayout(form)
        layout.addWidget(
            label("Scanning systems without permission is illegal in many places. Connections outside "
                  "the scope are blocked, and this confirmation is written to the local audit log.", "muted", True)
        )  # fmt: skip
        self.confirm = QCheckBox("I own these systems or have written permission to test them")
        layout.addWidget(self.confirm)
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        start = box.addButton("Start scan", QDialogButtonBox.ButtonRole.AcceptRole)
        start.setEnabled(False)
        self.confirm.toggled.connect(start.setEnabled)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        layout.addWidget(box)
        self.setMinimumWidth(460)


class ScanWorkspace(QWidget):
    """Form on top, hosts on the left, per-host evidence on the right."""

    report_changed = Signal(dict)

    def __init__(self, main: MainWindow, lab: LabNetwork | None = None) -> None:
        super().__init__()
        self.main, self.lab = main, lab
        self.report: Record | None = None
        self.job: Job | None = None
        self._confirmed: set[tuple[str, ...]] = set()

        self.target = QLineEdit()
        self.target.setPlaceholderText(
            "192.0.2.0/24 or web01" if lab else "IP address, CIDR range or host name"
        )
        self.target.setAccessibleName("Targets")
        self.target.returnPressed.connect(self.start)
        self.mode = QComboBox()
        self.mode.addItems(MODES)
        self.mode.setAccessibleName("Scan type")
        self.profile = QComboBox()
        for name, text in PROFILE_DESCRIPTIONS.items():
            self.profile.addItem(name.capitalize(), name)
            self.profile.setItemData(self.profile.count() - 1, text, Qt.ItemDataRole.ToolTipRole)
        self.profile.setCurrentIndex(self.profile.findData("balanced"))
        self.profile.setAccessibleName("Profile")
        self.start_button = button("Start scan", self.start, "Start the scan (Ctrl/Cmd+R)", True)
        self.stop_button = button("Stop", self.stop, "Stop and keep partial results (Esc)")
        self.stop_button.setEnabled(False)
        self.more = button("Options", self._toggle_options, "Scope, ports, timing and limits")
        self.more.setCheckable(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        if lab:
            layout.addWidget(
                label(
                    "Simulated network. Results here describe emulated hosts. No real system can be reached.",
                    "banner",
                )
            )
        target_label = label("Targets")
        target_label.setBuddy(self.target)
        layout.addLayout(
            row(
                target_label,
                self.target,
                self.mode,
                self.profile,
                self.more,
                self.start_button,
                self.stop_button,
            )
        )
        self.options = self._build_options()
        self.options.hide()
        layout.addWidget(self.options)
        self.error = label("", "error", True)
        self.error.setContentsMargins(10, 0, 10, 6)
        self.error.hide()
        layout.addWidget(self.error)
        layout.addWidget(self._build_results(), 1)
        if lab:
            self.target.setText("192.0.2.0/24")

    # -- construction ------------------------------------------------------------------------
    def _build_options(self) -> QWidget:
        panel = QWidget()
        self.scope = QLineEdit()
        self.scope.setPlaceholderText("Same as targets")
        self.scope.setToolTip("Addresses the scanner may contact, including redirects")
        self.exclude = QLineEdit()
        self.exclude.setPlaceholderText("None")
        self.ports = QLineEdit()
        self.ports.setPlaceholderText("From profile. Example: 22,80,8000-8100")
        self.udp = QLineEdit()
        self.udp.setPlaceholderText("None. Example: 53,123")
        self.timeout, self.rate, self.workers = QSpinBox(), QSpinBox(), QSpinBox()
        for box, low, high, suffix, special in (
            (self.timeout, 0, 30_000, " ms", "From profile"),
            (self.rate, 0, 2000, " conn/s", "From profile"),
            (self.workers, 0, 64, "", "From profile"),
        ):
            box.setRange(low, high)
            box.setSuffix(suffix)
            box.setSpecialValueText(special)
        self.timeout.setSingleStep(100)
        self.live_only = QCheckBox("Scan only hosts that respond to discovery")
        self.live_only.setChecked(True)
        left, right = QFormLayout(), QFormLayout()
        if self.lab is None:
            left.addRow("Scope", self.scope)
        left.addRow("Exclude", self.exclude)
        left.addRow("TCP ports", self.ports)
        left.addRow("UDP ports", self.udp)
        right.addRow("Timeout", self.timeout)
        right.addRow("Rate limit", self.rate)
        right.addRow("Parallel connections", self.workers)
        right.addRow("", self.live_only)
        both = row()
        both.addLayout(left, 3)
        both.addSpacing(16)
        both.addLayout(right, 2)
        panel.setLayout(both)
        return panel

    def _build_results(self) -> QWidget:
        def severity(f: Record) -> str:
            return str(f.get("severity")) if f.get("severity") in SEVERITY_RANK else "muted"

        prompt = (
            "Press Start scan to explore the simulated office network." if self.lab
            else "No results yet. Enter a target you are authorized to test, or open the Sandbox to practise."
        )  # fmt: skip
        self.hosts = RecordTable(
            [
                Column(
                    "Address",
                    lambda h: h["address"],
                    118,
                    lambda h: address_key(h["address"]),
                    mono=True,
                ),
                Column("Name", lambda h: h["target"] if h["target"] != h["address"] else "", 78),
                Column(
                    "State",
                    self._state,
                    62,
                    color=lambda h: STATE_COLORS.get(self._state(h), "medium"),
                ),
                Column("Open", lambda h: len(self._open(h)), 46, right=True),
                Column("Evidence", lambda h: (h.get("discovery") or {}).get("evidence", ""), 200),
            ],
            prompt,
        )
        self.port_table = RecordTable(
            [
                Column("Host", lambda p: p["_host"]["address"], 112, lambda p: address_key(p["_host"]["address"]), mono=True),
                Column("Port", lambda p: f"{p['port']}/{p.get('protocol', 'tcp')}", 76, lambda p: p["port"], mono=True),
                Column("State", lambda p: p["state"], 92, color=lambda p: STATE_COLORS.get(p["state"], "medium")),
                Column("Service", lambda p: self._service(p).get("service", p.get("service") or ""), 92),
                Column("Product", lambda p: " ".join(filter(None, (self._service(p).get("product"), self._service(p).get("version")))), 150),
                Column("Latency", lambda p: f"{p['latency_ms']} ms" if p.get("latency_ms") is not None else "", 76, lambda p: p.get("latency_ms"), right=True),
                Column("Evidence", lambda p: self._service(p).get("evidence") or p.get("evidence") or p.get("reason"), 300),
            ],
            "No port results for this selection.",
        )  # fmt: skip
        self.show_closed = QCheckBox("Show closed")
        self.show_closed.toggled.connect(lambda: self._fill())
        self.port_table.bar.addWidget(self.show_closed)
        self.findings = RecordTable(
            [
                Column(
                    "Severity",
                    lambda f: f.get("severity"),
                    96,
                    lambda f: SEVERITY_RANK.get(str(f.get("severity")), 9),
                    severity,
                ),
                Column("Finding", lambda f: f.get("title"), 330),
                Column("Host", lambda f: f.get("asset"), 118, mono=True),
                Column("Port", lambda f: f.get("port"), 52, mono=True),
                Column("Type", lambda f: f.get("category"), 110),
                Column("Confidence", lambda f: f.get("confidence"), 80),
                Column("Evidence", lambda f: f.get("evidence"), 300),
            ],
            "No findings for this selection. That covers only the checks this scan ran.",
        )
        self.http = RecordTable(
            [
                Column("URL", lambda h: h.get("url"), 220, mono=True),
                Column("Status", lambda h: h.get("status") or "error", 60),
                Column("Title", lambda h: h.get("title") or h.get("error"), 180),
                Column("Server", lambda h: h.get("headers", {}).get("server"), 130),
                Column(
                    "Ends at",
                    lambda h: h.get("final_url") if h.get("final_url") != h.get("url") else "",
                    200,
                ),
                Column("Auth", lambda h: ", ".join(h.get("auth_schemes", [])), 70),
            ],
            "No web services were inspected.",
        )
        self.tls = RecordTable(
            [
                Column("Host", lambda t: f"{t['_host']['address']}:{t['port']}", 140, mono=True),
                Column("Protocol", lambda t: t.get("protocol"), 72),
                Column("Subject", lambda t: t.get("subject") or t.get("error"), 230),
                Column("Trusted", lambda t: {True: "yes", False: "no"}.get(t.get("chain_trusted"), ""), 62, color=lambda t: "high" if t.get("chain_trusted") is False else None),
                Column("Name match", lambda t: {True: "yes", False: "no"}.get(t.get("hostname_match"), ""), 84, color=lambda t: "high" if t.get("hostname_match") is False else None),
                Column("Days left", lambda t: t.get("days_remaining"), 70, color=lambda t: "high" if (t.get("days_remaining") or 0) < 0 else None, right=True),
                Column("Key", lambda t: f"{t.get('key_type') or ''} {t.get('key_bits') or ''}".strip(), 90),
            ],
            "No TLS services were inspected.",
        )  # fmt: skip
        self.summary = QPlainTextEdit()
        self.summary.setReadOnly(True)
        self.hosts.selected.connect(lambda _h: self._fill())
        self.silent = QCheckBox("Show silent")
        self.silent.setToolTip("Include addresses that gave no answer")
        self.silent.toggled.connect(lambda: self._fill_hosts())
        self.hosts.bar.addWidget(self.silent)
        self.hosts.bar.addWidget(
            button("All hosts", self._clear_host, "Show results for every host")
        )
        self.findings.selected.connect(
            lambda f: self.main.explain(
                assistant.explain_finding(f, bool(self.report and self.report.get("synthetic")))
            )
        )
        self.port_table.selected.connect(
            lambda p: self.main.explain(assistant.explain_port(p, self._service(p) or None))
        )
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for title, widget in (
            ("Ports", self.port_table),
            ("Findings", self.findings),
            ("HTTP", self.http),
            ("TLS", self.tls),
            ("Run details", self.summary),
        ):
            self.tabs.addTab(widget, title)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.hosts)
        splitter.addWidget(self.tabs)
        splitter.setSizes([400, 760])
        splitter.setChildrenCollapsible(False)
        self.splitter = splitter
        return splitter

    # -- accessors ---------------------------------------------------------------------------
    @staticmethod
    def _open(host: Record) -> list[Record]:
        return [p for p in host.get("ports", []) if p.get("state") == "open"]

    def _state(self, host: Record) -> str:
        if self._open(host):
            return "up"
        found = (host.get("discovery") or {}).get("state")
        if found:
            return str(found)
        return "up" if any(p.get("state") == "closed" for p in host.get("ports", [])) else "unknown"

    @staticmethod
    def _service(port: Record) -> Record:
        if port.get("protocol") == "udp":
            return {}
        return next(
            (s for s in port["_host"].get("services", []) if s.get("port") == port["port"]), {}
        )

    # -- scanning ----------------------------------------------------------------------------
    def _toggle_options(self) -> None:
        self.options.setVisible(self.more.isChecked())

    def build_options(self) -> ScanOptions:
        """Translate the form into validated engine options."""
        profile = str(self.profile.currentData())
        mode = self.mode.currentText()
        targets = split_targets(self.target.text())
        many = len(targets) > 1 or any("/" in t for t in targets)
        discovery_only = mode == "Host discovery"
        full = mode == "Full assessment"
        overrides: Record = {
            "ports": self.ports.text().strip() or None,
            "udp_ports": self.udp.text().strip() or None,
            "timeout": self.timeout.value() / 1000 if self.timeout.value() else None,
            "rate": float(self.rate.value()) if self.rate.value() else None,
            "workers": self.workers.value() or None,
            "discover": many or discovery_only,
            "only_responsive": many and self.live_only.isChecked(),
            "tcp_scan": not discovery_only,
            "services": not discovery_only,
            "web": full,
            "tls": full,
        }
        if discovery_only:
            overrides["udp_ports"] = None
        if self.lab is not None and not self.timeout.value():
            overrides["timeout"] = 0.5
        options = resolve_options(profile, {}, overrides)
        parse_ports(
            options.ports, max_ports=MAX_EXTENDED_PORTS if options.full_ports else MAX_PORTS
        )
        if options.udp_ports:
            parse_ports(options.udp_ports, max_ports=128)
        return options

    def start(self) -> None:
        if self.job is not None:
            return
        self._show_error(None)
        try:
            targets = split_targets(self.target.text())
            if not targets:
                raise UsageError("Enter at least one target")
            options = self.build_options()
            work = (
                self._lab_work(targets, options) if self.lab else self._real_work(targets, options)
            )
        except ProbeQuillError as exc:
            self._show_error(exc)
            return
        if work is None:
            return
        job = Job(work, self)
        self.job = job
        job.done.connect(self._finished)
        job.failed.connect(self._failed)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.main.track(job, "Lab scan" if self.lab else "Scan")
        job.start()

    def _lab_work(self, targets: list[str], options: ScanOptions) -> Any:
        from probequill.sandbox.network import assess_lab

        network = self.lab
        assert network is not None
        return lambda job: assess_lab(
            network, targets, options, EngineProgress(job), job.cancel
        ).to_dict()

    def _real_work(self, targets: list[str], options: ScanOptions) -> Any:
        allow = split_targets(self.scope.text()) or targets
        scope = Scope(allow, True)  # validates the scope text; nothing is contacted here
        exclude = split_targets(self.exclude.text())
        count = 0
        for target in targets:
            try:
                count += ipaddress.ip_network(target, strict=False).num_addresses
            except ValueError:
                count += 1
        if count > 1026:
            raise UsageError(
                "A scan covers at most 1,024 addresses", hint="Choose a smaller range."
            )
        if options.full_ports and count > 16:
            raise UsageError("Scanning all ports is limited to 16 hosts per run")
        ports = "no port scan" if not options.tcp_scan else f"TCP ports {options.ports}"
        traffic = f"{ports}, at most {options.rate:g} connections per second and {options.workers} at once"
        key = (*sorted(allow), "|", *sorted(targets))
        if key not in self._confirmed:
            if (
                AuthorizationDialog(self, allow, count, traffic).exec()
                != QDialog.DialogCode.Accepted
            ):
                self.main.say("Scan cancelled: authorization was not confirmed.")
                return None
            self._confirmed.add(key)
        directory = self.main.store.directory

        def work(job: Job) -> Record:
            run_id = uuid.uuid4().hex[:12]
            name = ",".join(targets)[:200]
            audit(
                directory,
                "started",
                name,
                {
                    "interface": "desktop",
                    "allow": allow,
                    "authorized": True,
                    "options": vars(options),
                },
                run_id,
            )
            try:
                job.phase.emit("Resolving targets", 0)
                endpoints = expand_targets(targets, scope, max_hosts=1024, exclude=exclude)
                context = ScanContext(
                    scope=scope, timeout=options.timeout, retries=options.retries, rate=options.rate,
                    cancel=job.cancel, max_response_bytes=options.max_response_bytes,
                )  # fmt: skip
                result = run_assessment(
                    "assess" if options.web else "scan" if options.tcp_scan else "discover",
                    targets, endpoints, options, context, allow, EngineProgress(job), run_id,
                )  # fmt: skip
            except Exception as exc:
                audit(directory, "failed", name, {"error": str(exc)}, run_id)
                raise
            audit(
                directory,
                result.status,
                name,
                {
                    "hosts": len(result.hosts),
                    "findings": len(result.findings),
                    "stats": result.stats.to_dict(),
                },
                run_id,
            )
            return result.to_dict()

        return work

    def stop(self) -> None:
        if self.job is not None:
            self.job.cancel.set()
            self.stop_button.setEnabled(False)
            self.main.say("Stopping. Results collected so far will be kept.")

    def _end(self) -> None:
        self.job = None
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

    def _failed(self, exc: Exception) -> None:
        self._end()
        self._show_error(exc)

    def _finished(self, report: Record) -> None:
        self._end()
        self.main.store_run(report)
        self.show_report(report)
        total, found = len(report["hosts"]), len(report["findings"])
        live = sum(self._state(h) == "up" for h in report["hosts"])
        opened = sum(len(self._open(h)) for h in report["hosts"])
        state = "Scan stopped early" if report["status"] == "interrupted" else "Scan finished"
        self.main.say(
            f"{state}: {live} of {total} addresses responded, {opened} open ports, {found} findings in {report['duration_seconds']:.1f} s"
        )
        if report["hosts"] and not any(self._state(h) == "up" for h in report["hosts"]):
            self._no_answer(report)

    def _no_answer(self, report: Record) -> None:
        """Explain the most common reason for an empty result: the wrong network."""
        network = local_network()
        first = report["hosts"][0]["address"]
        ip = ipaddress.ip_address(first)
        if self.lab or not ip.is_private or ip.is_loopback or network.on_link(first):
            return
        here = (
            network.primary.ipv4[0]
            if network.primary and network.primary.ipv4
            else "another network"
        )
        self._show_error(
            UsageError(f"No host answered. {first} is not on this computer's network", hint=f"You are connected to {ipaddress.ip_interface(here).network}." if "/" in here else None)
        )  # fmt: skip

    def _show_error(self, exc: Exception | None) -> None:
        self.error.setVisible(exc is not None)
        if exc is not None:
            hint = getattr(exc, "hint", None)
            self.error.setText(
                f"{str(exc).rstrip('.') or type(exc).__name__}." + (f" {hint}" if hint else "")
            )

    # -- results -----------------------------------------------------------------------------
    def show_report(self, report: Record) -> None:
        """Display a schema-v3 report (fresh, saved or imported)."""
        self.report = report
        self._clear_host()
        for host in report["hosts"]:
            for kind in ("ports", "udp", "http", "tls"):
                host[kind] = [
                    item for item in host.get(kind, []) if isinstance(item, dict) and "port" in item
                ]
        self._fill_hosts()
        self._fill()
        if report.get("findings"):
            self.tabs.setCurrentWidget(self.findings)
        stats = report.get("stats") or {}
        lines = [
            f"Run          {report.get('run_id')}  ({report.get('command')}, {report.get('status')})",
            f"Source       {'SIMULATED LAB' if report.get('synthetic') else 'Network scan or import'}",
            f"Started      {report.get('started_at')}",
            f"Duration     {report.get('duration_seconds')} s",
            f"Targets      {', '.join(map(str, report.get('targets', [])))}",
            f"Scope        {', '.join(map(str, report.get('scope', [])))}",
            f"Connections  {stats.get('tcp_attempts', 0)} TCP, {stats.get('udp_probes', 0)} UDP, {stats.get('tcp_timeouts', 0)} timeouts",
            "", "Limitations", *(f"  • {item}" for item in report.get("limitations", [])),
        ]  # fmt: skip
        self.summary.setFont(theme.mono())
        self.summary.setPlainText("\n".join(lines))
        self.report_changed.emit(report)

    def _fill_hosts(self) -> None:
        if self.report is None:
            return
        rows = sorted(
            self.report["hosts"], key=lambda h: (self._state(h) != "up", address_key(h["address"]))
        )
        live = [h for h in rows if self._state(h) == "up"]
        # Hide unanswered addresses only when something did answer, so an empty scan stays visible.
        self.hosts.set_rows(live if live and not self.silent.isChecked() else rows)
        hidden = len(rows) - len(self.hosts.model.rows)
        self.silent.setText(f"Show silent ({hidden})" if hidden else "Show silent")

    def _clear_host(self) -> None:
        self.hosts.view.clearSelection()
        self.hosts.view.setCurrentIndex(self.hosts.proxy.index(-1, -1))
        self._fill()

    def select_host(self, address: str) -> None:
        self.hosts.select_record(lambda h: h["address"] == address)

    def _fill(self) -> None:
        if self.report is None:
            return
        chosen = self.hosts.current()
        hosts = [chosen] if chosen else self.report["hosts"]

        def collect(kind: str) -> list[Record]:
            return [{**item, "_host": h} for h in hosts for item in h.get(kind, [])]

        ports = collect("ports") + [{"protocol": "udp", **u} for u in collect("udp")]
        if not self.show_closed.isChecked():
            ports = [p for p in ports if p["state"] != "closed"]
        self.port_table.set_rows(ports)
        self.http.set_rows(collect("http"))
        self.tls.set_rows(collect("tls"))
        findings = self.report.get("findings", [])
        if chosen:
            names = {
                chosen["address"],
                chosen["target"],
                f"{chosen['target']} ({chosen['address']})",
            }
            findings = [f for f in findings if f.get("asset") in names]
        self.findings.set_rows(findings)
        for position, (title, table) in enumerate(
            (
                ("Ports", self.port_table),
                ("Findings", self.findings),
                ("HTTP", self.http),
                ("TLS", self.tls),
            )
        ):
            count = len(table.model.rows)
            if table is self.port_table:  # unanswered ports are listed but are not a result
                count = sum(p["state"] == "open" for p in table.model.rows)
            self.tabs.setTabText(position, f"{title} {count}" if count else title)
