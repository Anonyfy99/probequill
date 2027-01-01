"""Traffic workspace: capture files, live capture, packet inspection and analysis."""

from __future__ import annotations

from datetime import datetime
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QLineEdit,
    QPlainTextEdit,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from probequill import assistant
from probequill.errors import ProbeQuillError
from probequill.gui import theme
from probequill.gui.widgets import Column, HexView, Job, RecordTable, button, label, row
from probequill.interfaces import local_network
from probequill.packets.analysis import Conversation, TrafficReport, analyze, follow_stream
from probequill.packets.capture import LiveCapture, find_tool, needs_elevation
from probequill.packets.dissect import Decoded, dissect
from probequill.packets.filters import compile_filter
from probequill.packets.pcapio import CaptureNotes, Packet, encode_pcap, read_capture

if TYPE_CHECKING:
    from probequill.gui.main import MainWindow

LIMIT = 200_000


def size_text(value: float) -> str:
    for unit in ("B", "kB", "MB"):
        if value < 1000:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1000
    return f"{value:.1f} GB"


class StreamDialog(QDialog):
    """Both directions of one conversation in order."""

    def __init__(self, parent: QWidget, chunks: list[tuple[bool, bytes]], title: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(760, 520)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setFont(theme.mono())
        cursor = QTextCursor(text.document())
        for client, data in chunks:
            style = QTextCharFormat()
            style.setForeground(theme.color("high" if client else "low"))
            shown = data[:200_000].decode("utf-8", "replace").replace("\r\n", "\n")
            shown = "".join(c if c.isprintable() or c in "\n\t" else "·" for c in shown)
            cursor.insertText(("From client\n" if client else "From server\n"), style)
            cursor.insertText(shown.rstrip("\n") + "\n\n", style)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(text)
        layout.addLayout(
            row(
                label("Each direction is labelled. Unprintable bytes appear as ·", "muted"),
                1,
                button("Close", self.accept),
            )
        )


class TrafficWorkspace(QWidget):
    def __init__(self, main: MainWindow) -> None:
        super().__init__()
        self.main = main
        self.packets: list[Decoded] = []
        self.report = TrafficReport()
        self.capture: LiveCapture | None = None
        self._matches = compile_filter("")
        self._analyzed = 0
        self._busy = False
        self.timer = QTimer(self, interval=400)
        self.timer.timeout.connect(self._poll)

        self.interface = QComboBox()
        self.interface.setAccessibleName("Capture interface")
        self.bpf = QLineEdit()
        self.bpf.setPlaceholderText("Capture filter, e.g. port 53")
        self.bpf.setToolTip("BPF expression applied while capturing")
        self.bpf.setMaximumWidth(240)
        self.start_button = button("Start capture", self.start_capture, primary=True)
        self.stop_button = button("Stop", self.stop_capture, "Stop capturing (Esc)")
        self.stop_button.setEnabled(False)
        self.permission = label("", "muted")
        self.source = label("No capture open", "muted")
        self.filter = QLineEdit()
        self.filter.setPlaceholderText(
            "Display filter, e.g. ip.addr == 192.0.2.10 && tcp.port == 443"
        )
        self.filter.setClearButtonEnabled(True)
        self.filter.setFont(theme.mono())
        self.filter.setAccessibleName("Display filter")
        self.filter.returnPressed.connect(self.apply_filter)
        self.filter.textChanged.connect(self._check_filter)
        self.filter_error = label("", "error")

        self.simulated = label(
            "Simulated lab capture. These packets were generated and never crossed a network.",
            "banner",
        )
        self.simulated.hide()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.simulated)
        layout.addLayout(
            row(button("Open file…", self.open_dialog, "Open a pcap or pcapng file"), button("Save as…", self.save_dialog, "Save displayed packets as pcap"),
                self.source, 1, self.permission, self.interface, self.bpf, self.start_button, self.stop_button)
        )  # fmt: skip
        layout.addLayout(
            row(
                self.filter,
                button("Apply", self.apply_filter),
                self.filter_error,
                margins=(8, 0, 8, 6),
            )
        )
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._packets_tab(), "Packets")
        self.tabs.addTab(self._alerts(), "Alerts")
        self.tabs.addTab(self._conversations(), "Conversations")
        self.tabs.addTab(self._endpoints(), "Endpoints")
        self.tabs.addTab(self._protocols(), "Protocols")
        layout.addWidget(self.tabs, 1)
        self._load_interfaces()

    # -- construction ------------------------------------------------------------------------
    def _packets_tab(self) -> QWidget:
        def tint(p: Decoded) -> str | None:
            if p.malformed or "RST" in p.info[:60]:
                return "high"
            return {"DNS": "low", "mDNS": "low", "ARP": "medium", "HTTP": "good"}.get(p.protocol)

        self.table = RecordTable(
            [
                Column("No.", lambda p: p.packet.number, 58, right=True),
                Column("Time", lambda p: f"{p.packet.timestamp - self._base():.6f}", 92, lambda p: p.packet.timestamp, mono=True, right=True),
                Column("Source", lambda p: p.source, 150, mono=True),
                Column("Destination", lambda p: p.destination, 150, mono=True),
                Column("Protocol", lambda p: p.protocol, 70, color=tint),
                Column("Length", lambda p: p.packet.original_length, 58, right=True),
                Column("Info", lambda p: p.info, 400),
            ],
            "Open a capture file, start a live capture, or load a practice capture from the Sandbox.",
            search=False,
        )  # fmt: skip
        self.table.selected.connect(self._inspect)
        self.table.activated.connect(self.follow)
        self.table.extra_actions = [
            ("Follow stream", self.follow),
            ("Filter this conversation", self._filter_conversation),
        ]
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setAccessibleName("Packet details")
        self.tree.currentItemChanged.connect(self._field_selected)
        self.tree.itemDoubleClicked.connect(self._filter_field)
        self.hex = HexView()
        lower = QSplitter(Qt.Orientation.Horizontal)
        lower.addWidget(self.tree)
        lower.addWidget(self.hex)
        lower.setSizes([560, 520])
        whole = QSplitter(Qt.Orientation.Vertical)
        whole.addWidget(self.table)
        whole.addWidget(lower)
        whole.setSizes([420, 260])
        whole.setChildrenCollapsible(False)
        return whole

    def _alerts(self) -> QWidget:
        self.alerts = RecordTable(
            [
                Column("Severity", lambda o: o.severity, 80, lambda o: ("critical", "high", "medium", "low").index(o.severity), lambda o: o.severity),
                Column("Certainty", lambda o: o.certainty, 82),
                Column("Alert", lambda o: o.title, 290),
                Column("Source", lambda o: o.source, 130, mono=True),
                Column("Destination", lambda o: o.destination, 150, mono=True),
                Column("Evidence", lambda o: o.evidence, 300),
            ],
            "No suspicious patterns were detected. That is not proof that the traffic is harmless.",
        )  # fmt: skip
        self.alerts.selected.connect(lambda o: self.main.explain(assistant.explain_observation(o)))
        self.alerts.activated.connect(lambda o: self.go_to(o.packets[0]) if o.packets else None)
        self.alerts.extra_actions = [
            ("Go to first packet", lambda o: self.go_to(o.packets[0]) if o.packets else None)
        ]
        return self.alerts

    def _conversations(self) -> QWidget:
        def port(number: int | None) -> str:
            return "" if number is None else str(number)

        self.talks = RecordTable(
            [
                Column("Protocol", lambda c: c.application or c.protocol.upper(), 76),
                Column("Address A", lambda c: c.a, 140, mono=True),
                Column("Port A", lambda c: port(c.a_port), 58, lambda c: c.a_port or 0, mono=True),
                Column("Address B", lambda c: c.b, 140, mono=True),
                Column("Port B", lambda c: port(c.b_port), 58, lambda c: c.b_port or 0, mono=True),
                Column("Packets", lambda c: c.packets, 62, right=True),
                Column(
                    "A → B", lambda c: size_text(c.bytes_ab), 74, lambda c: c.bytes_ab, right=True
                ),
                Column(
                    "B → A", lambda c: size_text(c.bytes_ba), 74, lambda c: c.bytes_ba, right=True
                ),
                Column(
                    "Duration",
                    lambda c: f"{c.duration:.3f} s",
                    84,
                    lambda c: c.duration,
                    right=True,
                ),
            ],
            "No conversations.",
        )
        self.talks.activated.connect(self._filter_talk)
        self.talks.extra_actions = [("Show these packets", self._filter_talk)]
        return self.talks

    def _endpoints(self) -> QWidget:
        self.ends = RecordTable(
            [
                Column("Address", lambda e: e[0], 260, mono=True),
                Column("Packets", lambda e: e[1], 80, right=True),
                Column("Bytes", lambda e: size_text(e[2]), 90, lambda e: e[2], right=True),
                Column("Share of bytes", lambda e: f"{e[3]:.1%}", 100, lambda e: e[3]),
            ],
            "No endpoints.",
        )
        return self.ends

    def _protocols(self) -> QWidget:
        self.kinds = RecordTable(
            [
                Column("Protocol", lambda k: k[0], 160),
                Column("Packets", lambda k: k[1], 90, right=True),
                Column("Share of packets", lambda k: f"{k[2]:.1%}", 120, lambda k: k[2]),
            ],
            "No protocols.",
        )
        self.kinds_total = label("", "muted")
        self.kinds.bar.addWidget(self.kinds_total)
        return self.kinds

    def _load_interfaces(self) -> None:
        network = local_network()
        self.interface.clear()
        for item in network.interfaces:
            if item.up and (item.ipv4 or item.is_loopback):
                shown = item.ipv4[0].split("/")[0] if item.ipv4 else "no IPv4"
                self.interface.addItem(f"{item.name} ({shown})", item.name)
        default = self.interface.findData(network.gateway_interface)
        self.interface.setCurrentIndex(max(0, default))
        if find_tool() is None:
            self.permission.setText("Live capture unavailable: no capture tool found")
            self.start_button.setEnabled(False)
        elif needs_elevation():
            self.permission.setText("Needs administrator approval")
            self.permission.setToolTip(
                "The system asks for approval. Only tcpdump gets elevated rights, and it drops them once capturing starts."
            )

    def _base(self) -> float:
        return self.packets[0].packet.timestamp if self.packets else 0.0

    # -- loading and saving ------------------------------------------------------------------
    def open_dialog(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self, "Open capture", "", "Captures (*.pcap *.pcapng *.cap);;All files (*)"
        )
        if name:
            self.open_file(Path(name))

    def open_file(self, path: Path) -> None:
        if self.capture:
            self.stop_capture()

        def work(job: Job) -> tuple[list[Decoded], list[str]]:
            job.phase.emit("Reading capture", 0)
            notes = CaptureNotes()
            stream = read_capture(path, notes)
            decoded = []
            for packet in islice(stream, LIMIT):
                if job.cancel.is_set():
                    notes.messages.append("Loading was stopped early.")
                    break
                decoded.append(dissect(packet))
            if len(decoded) == LIMIT and next(stream, None) is not None:
                notes.messages.append(f"Only the first {LIMIT:,} packets were loaded.")
            return decoded, notes.messages

        job = Job(work, self)
        job.done.connect(lambda result: self._loaded(path.name, *result))
        job.failed.connect(lambda exc: self.main.show_error("Cannot open capture", exc))
        self.main.track(job, "Open capture")
        job.start()

    def load_packets(self, name: str, packets: list[Packet], simulated: bool = False) -> None:
        if self.capture:
            self.stop_capture()
        self._loaded(name, [dissect(p) for p in packets], [], simulated)

    def _loaded(
        self, name: str, decoded: list[Decoded], notes: list[str], simulated: bool = False
    ) -> None:
        self.packets = decoded
        self.simulated.setVisible(simulated)
        self.source.setText(f"{name}: {len(decoded):,} packets")
        self.main.say(" ".join(notes) or f"Loaded {len(decoded):,} packets from {name}")
        self.filter.clear()
        self.apply_filter()
        self._analyze()

    def save_dialog(self) -> None:
        rows = self.table.model.rows
        if not rows:
            self.main.say("There are no packets to save.")
            return
        name, _ = QFileDialog.getSaveFileName(
            self, "Save displayed packets", "capture.pcap", "pcap (*.pcap)"
        )
        if name:
            try:
                Path(name).write_bytes(encode_pcap(p.packet for p in rows))
            except (OSError, ProbeQuillError) as exc:
                self.main.show_error("Cannot save capture", exc)
            else:
                self.main.say(f"Saved {len(rows):,} packets to {name}")

    # -- live capture ------------------------------------------------------------------------
    def start_capture(self) -> None:
        try:
            self.capture = LiveCapture(
                str(self.interface.currentData() or ""), self.bpf.text().strip()
            )
            self.capture.start()
        except (ProbeQuillError, OSError) as exc:
            self._discard()
            self.main.show_error("Cannot start capture", exc)
            return
        self.packets, self._analyzed = [], 0
        self.simulated.hide()
        self.table.set_rows([])
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.source.setText("Waiting for approval…" if self.capture.elevated else "Capturing…")
        self.timer.start()

    def _poll(self) -> None:
        if self.capture is None:
            return
        running = self.capture.running
        try:
            fresh = [dissect(p) for p in self.capture.poll()]
        except ProbeQuillError as exc:
            self.main.show_error("Capture failed", exc)
            self.stop_capture()
            return
        if fresh:
            follow = self.table.view.verticalScrollBar()
            at_end = follow.value() >= follow.maximum() - 2
            self.packets += fresh
            self.table.append_rows([p for p in fresh if self._matches(p)])
            if at_end:
                self.table.view.scrollToBottom()
            self.source.setText(
                f"Capturing on {self.interface.currentData()}: {len(self.packets):,} packets"
            )
            if len(self.packets) > self._analyzed * 1.5 + 200:
                self._analyze()
        elif not running:
            self.stop_capture()

    def stop_capture(self) -> None:
        if self.capture is None:
            return
        self.timer.stop()
        capture, self.capture = self.capture, None
        capture.stop()
        try:
            fresh = [dissect(p) for p in capture.poll()]
        except ProbeQuillError:
            fresh = []
        self.packets += fresh
        problem = capture.error()
        capture.close()
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.source.setText(f"Live capture: {len(self.packets):,} packets")
        self.apply_filter()
        self._analyze()
        if problem:
            self.main.show_error("Capture ended", ProbeQuillError(problem))

    def _discard(self) -> None:
        if self.capture is not None:
            self.capture.close()
            self.capture = None

    def shutdown(self) -> None:
        self.timer.stop()
        if self.capture is not None:
            self.capture.stop()
            self._discard()

    # -- filtering and inspection ------------------------------------------------------------
    def _check_filter(self, text: str) -> None:
        try:
            compile_filter(text)
            state = "good" if text.strip() else ""
            self.filter_error.clear()
        except ProbeQuillError:
            state = "bad"
        self.filter.setProperty("state", state)
        self.filter.style().polish(self.filter)
        if not text:
            self.apply_filter()

    def apply_filter(self) -> None:
        try:
            self._matches = compile_filter(self.filter.text())
        except ProbeQuillError as exc:
            self.filter_error.setText(f"{exc}. {exc.hint or ''}".strip())
            return
        self.filter_error.clear()
        shown = [p for p in self.packets if self._matches(p)]
        self.table.set_rows(shown)
        if self.filter.text().strip():
            self.main.say(f"{len(shown):,} of {len(self.packets):,} packets match the filter")

    def set_filter(self, text: str) -> None:
        self.filter.setText(text)
        self.apply_filter()
        self.tabs.setCurrentIndex(0)

    def _inspect(self, packet: Decoded) -> None:
        self.tree.clear()
        frame = QTreeWidgetItem(
            [
                f"Frame {packet.packet.number}: {packet.packet.original_length} bytes, {len(packet.packet.data)} captured"
            ]
        )
        if packet.packet.timestamp:
            frame.addChild(
                QTreeWidgetItem(
                    [
                        f"Arrival time: {datetime.fromtimestamp(packet.packet.timestamp).astimezone():%Y-%m-%d %H:%M:%S.%f %Z}"
                    ]
                )
            )
        self.tree.addTopLevelItem(frame)
        for layer in packet.layers:
            top = QTreeWidgetItem([layer.title + (" [malformed]" if layer.malformed else "")])
            top.setData(0, Qt.ItemDataRole.UserRole, (layer.offset, layer.length, None, None))
            for item in layer.fields:
                child = QTreeWidgetItem([f"{item.label}: {item.text}"])
                child.setData(
                    0, Qt.ItemDataRole.UserRole, (item.offset, item.length, item.name, item.value)
                )
                child.setToolTip(0, f"{item.name}. Double-click to filter.")
                top.addChild(child)
            self.tree.addTopLevelItem(top)
            top.setExpanded(layer is packet.layers[-1])
        self.hex.show_bytes(packet.packet.data)
        self.main.explain(assistant.explain_packet(packet))

    def _field_selected(self, item: QTreeWidgetItem | None, _previous: Any = None) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole) if item else None
        if data:
            self.hex.highlight(data[0], data[1])

    def _filter_field(self, item: QTreeWidgetItem) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not data or not data[2]:
            return
        value = data[3]
        if isinstance(value, bool):
            text = str(int(value))
        elif isinstance(value, int):
            text = str(value)
        else:
            escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
            text = f'"{escaped}"'
        self.set_filter(f"{data[2]} == {text}")

    def go_to(self, number: int) -> None:
        self.filter.clear()
        self.tabs.setCurrentIndex(0)
        self.table.select_record(lambda p: p.packet.number == number)

    def follow(self, packet: Decoded) -> None:
        chunks = follow_stream(self.packets, packet)
        if not chunks:
            self.main.say("This packet's conversation carries no TCP or UDP data.")
            return
        StreamDialog(
            self, chunks, f"{packet.source}:{packet.sport} and {packet.destination}:{packet.dport}"
        ).exec()

    @staticmethod
    def conversation_filter(
        kind: str, a: str, a_port: int | None, b: str, b_port: int | None
    ) -> str:
        family = (
            "ipv6"
            if ":" in a and len(a) != 17
            else "eth"
            if len(a) == 17 and a.count(":") == 5
            else "ip"
        )
        text = f"{family}.addr == {a} && {family}.addr == {b}"
        if a_port is not None and b_port is not None:
            text += f" && {kind}.port == {a_port} && {kind}.port == {b_port}"
        return text

    def _filter_conversation(self, p: Decoded) -> None:
        kind = "tcp" if p.layer("tcp") else "udp"
        if p.layer("arp") or not (p.source and p.destination):
            self.set_filter("arp")
        else:
            self.set_filter(
                self.conversation_filter(kind, p.source, p.sport, p.destination, p.dport)
            )

    def _filter_talk(self, c: Conversation) -> None:
        self.set_filter(self.conversation_filter(c.protocol, c.a, c.a_port, c.b, c.b_port))

    # -- analysis ----------------------------------------------------------------------------
    def _analyze(self) -> None:
        if self._busy:
            return
        self._busy = True
        packets = list(self.packets)
        self._analyzed = len(packets)
        job = Job(lambda _job: analyze(packets), self)
        job.done.connect(self._analysis_ready)
        job.failed.connect(lambda _exc: setattr(self, "_busy", False))
        job.start()

    def _analysis_ready(self, report: TrafficReport) -> None:
        self._busy = False
        if self.capture is None and report.packets != len(self.packets):
            self._analyze()  # packets arrived while the analysis ran
            return
        self.report = report
        self.alerts.set_rows(report.observations)
        self.talks.set_rows(report.conversations)
        total = max(1, report.bytes)
        ends = sorted(report.endpoints.items(), key=lambda e: -e[1][1])
        self.ends.set_rows([(a, n, size, size / total) for a, (n, size) in ends])
        self.kinds.set_rows(
            [(k, n, n / max(1, report.packets)) for k, n in report.protocols.most_common()]
        )
        self.kinds_total.setText(
            f"{report.packets:,} packets, {size_text(report.bytes)}, {report.duration:.1f} s, {report.malformed} malformed"
        )
        self.tabs.setTabText(
            1, f"Alerts {len(report.observations)}" if report.observations else "Alerts"
        )
