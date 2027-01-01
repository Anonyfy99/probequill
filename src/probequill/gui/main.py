"""Main window, application start-up, logging and crash handling."""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
import traceback
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from PySide6.QtCore import QByteArray, QEvent, QObject, Qt, QUrl, Signal
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QDesktopServices,
    QFileOpenEvent,
    QIcon,
    QKeySequence,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QDockWidget,
    QFileDialog,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from probequill import __version__, assistant
from probequill.gui import theme
from probequill.gui.lab import SandboxWorkspace
from probequill.gui.nettools import NetworkWorkspace
from probequill.gui.recon import ScanWorkspace
from probequill.gui.sessions import EXPORTS, SessionsWorkspace, export_report
from probequill.gui.topology import TopologyWorkspace
from probequill.gui.traffic import TrafficWorkspace
from probequill.gui.widgets import Job, button, label, row
from probequill.reporting import esc, report_stem
from probequill.store import Store

log = logging.getLogger("probequill")
NARROW = 1100  # below this width the guide panel would crowd the workspace
WORKSPACES = ("Recon", "Traffic", "Topology", "Network", "Sandbox", "Sessions")


class JsonFormatter(logging.Formatter):
    """One JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry)


class _Bridge(QObject):
    line = Signal(str)


class PanelHandler(logging.Handler):
    """Forwards log lines to the Activity panel from any thread."""

    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.bridge = _Bridge()

    def emit(self, record: logging.LogRecord) -> None:
        stamp = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        try:
            self.bridge.line.emit(f"{stamp}  {record.getMessage()}")
        except RuntimeError:
            pass


def configure_logging(directory: Path) -> PanelHandler:
    folder = directory / "logs"
    folder.mkdir(mode=0o700, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        folder / "probequill.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(JsonFormatter())
    panel = PanelHandler()
    log.handlers = [handler, panel]
    log.setLevel(logging.INFO)
    return panel


class MainWindow(QMainWindow):
    def __init__(self, store: Store, panel: PanelHandler | None = None) -> None:
        super().__init__()
        self.store = store
        self.setWindowTitle("ProbeQuill")
        self.resize(1280, 820)
        self._narrow = False
        self._guide_was_open = True
        self.setMinimumSize(860, 560)
        sessions = store.sessions()
        known = {s.id for s in sessions}
        wanted = store.get("session")
        self.session_id: int = (
            wanted
            if wanted in known
            else sessions[0].id
            if sessions
            else store.create_session("Default")
        )
        self._job: Job | None = None

        self.recon = ScanWorkspace(self)
        self.traffic = TrafficWorkspace(self)
        self.topology = TopologyWorkspace()
        self.network = NetworkWorkspace(self)
        self.sandbox = SandboxWorkspace(self)
        self.sessions = SessionsWorkspace(self)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setObjectName("workspaces")
        for name in WORKSPACES:
            self.tabs.addTab(getattr(self, name.lower()), name)
        self.setCentralWidget(self.tabs)
        self.recon.report_changed.connect(self.topology.show_report)
        self.sandbox.scanner.report_changed.connect(self.topology.show_report)
        self.topology.host_opened.connect(self._open_host)
        self._build_docks()
        self._build_status()
        self._build_menus()
        if panel:
            panel.bridge.line.connect(self.activity.appendPlainText)
        self.activate_session(self.session_id)
        for key, restore in (("geometry", self.restoreGeometry), ("layout", self.restoreState)):
            saved = store.get(key)
            if saved:
                restore(QByteArray.fromBase64(saved.encode()))

    # -- construction ------------------------------------------------------------------------
    def _build_docks(self) -> None:
        guide = QWidget()
        layout = QVBoxLayout(guide)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.guide = QTextBrowser()
        self.guide.setOpenLinks(False)
        self.guide.document().setDocumentMargin(10)
        self.question = QLineEdit()
        self.question.setPlaceholderText("Look up a term, e.g. what is HSTS?")
        self.question.setAccessibleName("Look up a term")
        self.question.returnPressed.connect(self._ask)
        layout.addWidget(self.guide)
        layout.addLayout(row(self.question, button("Look up", self._ask)))
        self._answer = assistant.Answer(
            "Guide", note="Select a finding, port, alert or packet to see what the evidence shows, what it may mean and what to check next. Works offline. Nothing leaves this computer.",
        )  # fmt: skip
        self.guide_dock = self._dock("Guide", guide, Qt.DockWidgetArea.RightDockWidgetArea)
        self.guide_dock.setMinimumWidth(230)
        self.resizeDocks([self.guide_dock], [290], Qt.Orientation.Horizontal)
        self.activity = QPlainTextEdit()
        self.activity.setReadOnly(True)
        self.activity.setMaximumBlockCount(1000)
        self.activity_dock = self._dock(
            "Activity", self.activity, Qt.DockWidgetArea.BottomDockWidgetArea
        )
        self.activity_dock.hide()
        self._render_answer()

    def _dock(self, title: str, widget: QWidget, area: Qt.DockWidgetArea) -> QDockWidget:
        dock = QDockWidget(title, self)
        dock.setObjectName(title)
        dock.setWidget(widget)
        self.addDockWidget(area, dock)
        return dock

    def _build_status(self) -> None:
        self.task = label("")
        self.bar = QProgressBar()
        self.bar.setFixedWidth(200)
        self.active = label("")
        for widget in (self.task, self.bar, self.active):
            self.statusBar().addPermanentWidget(widget)
        self.task.hide()
        self.bar.hide()

    def _build_menus(self) -> None:
        keys = QKeySequence.StandardKey

        def add(menu: Any, text: str, action: Callable[[], Any], shortcut: Any = None) -> QAction:
            item = QAction(text, self)
            item.triggered.connect(lambda: action())
            if shortcut:
                item.setShortcut(shortcut)
            menu.addAction(item)
            return item

        file = self.menuBar().addMenu("&File")
        add(file, "Open capture…", self._open_capture, keys.Open)
        add(file, "Import results…", self.sessions.import_dialog, "Ctrl+I")
        add(file, "Export current results…", self._export_current, "Ctrl+E")
        file.addSeparator()
        add(
            file,
            "Show data folder",
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.store.directory))),
        )
        file.addSeparator()
        leave = add(file, "Quit", self.close, keys.Quit)
        leave.setMenuRole(QAction.MenuRole.QuitRole)
        scan = self.menuBar().addMenu("&Scan")
        add(scan, "Start", self._start, "Ctrl+R")
        add(scan, "Stop", self._stop, "Esc")
        add(scan, "Edit target", self._focus_target, "Ctrl+L")
        view = self.menuBar().addMenu("&View")
        for number, name in enumerate(WORKSPACES, 1):
            add(view, name, partial(self.show_workspace, name), f"Ctrl+{number}")
        view.addSeparator()
        for dock, shortcut in (
            (self.guide_dock, "Ctrl+Shift+G"),
            (self.activity_dock, "Ctrl+Shift+A"),
        ):
            toggle = dock.toggleViewAction()
            toggle.setShortcut(shortcut)
            view.addAction(toggle)
        add(view, "Switch light/dark theme", self.toggle_theme, "Ctrl+Shift+T")
        add(view, "Filter the current view", self._focus_filter, keys.Find)
        help_menu = self.menuBar().addMenu("&Help")
        add(help_menu, "Keyboard shortcuts", self._shortcuts)
        about = add(help_menu, "About ProbeQuill", self._about)
        about.setMenuRole(QAction.MenuRole.AboutRole)

    # -- services used by the workspaces -----------------------------------------------------
    def say(self, text: str) -> None:
        self.statusBar().showMessage(text, 15_000)
        log.info(text)

    def show_error(self, title: str, exc: Exception) -> None:
        log.warning("%s: %s", title, exc)
        hint = getattr(exc, "hint", None)
        box = QMessageBox(
            QMessageBox.Icon.Warning,
            title,
            f"{title}. {str(exc).rstrip('.')}.",
            QMessageBox.StandardButton.Ok,
            self,
        )
        if hint:
            box.setInformativeText(hint)
        box.open()

    def explain(self, answer: assistant.Answer) -> None:
        self._answer = answer
        self._render_answer()

    def _render_answer(self) -> None:
        a = self._answer
        parts = [f"<h4 style='margin-top:4px'>{esc(a.title)}</h4>"]
        if a.note:
            parts.append(f"<p style='color:{theme.hex_color('muted')}'>{esc(a.note)}</p>")
        for title, items in (
            ("Observed", a.facts),
            ("What it may mean", a.inferences),
            ("Next steps", a.next_steps),
        ):
            items = [i for i in items if i]
            if items:
                parts.append(
                    f"<p style='margin-bottom:2px'><b>{title}</b></p>"
                    + "".join(
                        f"<p style='margin-top:2px;margin-bottom:5px'>{esc(i)}</p>" for i in items
                    )
                )
        self.guide.setHtml("".join(parts))

    def _ask(self) -> None:
        if self.question.text().strip():
            self.explain(assistant.ask(self.question.text()))

    def track(self, job: Job, title: str) -> None:
        """Show a job's phase and progress in the status bar."""
        self._job = job
        self.task.setText(title)
        self.bar.setRange(0, 0)
        self.task.show()
        self.bar.show()

        def phase(name: str, total: int) -> None:
            if self._job is job:
                self.task.setText(f"{title}: {name}")
                self.bar.setRange(0, total)
                self.bar.setValue(0)

        def advance(amount: int) -> None:
            if self._job is job:
                self.bar.setValue(self.bar.value() + amount)

        def finish(_result: object) -> None:
            if self._job is job:
                self._job = None
                self.task.hide()
                self.bar.hide()

        job.phase.connect(phase)
        job.advanced.connect(advance)
        job.done.connect(finish)
        job.failed.connect(finish)

    def store_run(self, report: dict[str, Any]) -> None:
        self.store.save_run(self.session_id, report)
        self.sessions.refresh()

    def open_report(self, report: dict[str, Any]) -> None:
        """Show a saved or imported report in the workspace that matches its origin."""
        if report.get("synthetic"):
            self.sandbox.scanner.show_report(report)
            self.sandbox.tabs.setCurrentWidget(self.sandbox.scanner)
            self.show_workspace("Sandbox")
        else:
            self.recon.show_report(report)
            self.show_workspace("Recon")

    def export_report(self, report: dict[str, Any]) -> None:
        folder = Path(self.store.get("export_folder", str(Path.home())))
        name, kind = QFileDialog.getSaveFileName(
            self, "Export results", str(folder / f"{report_stem(report)}.pdf"), EXPORTS
        )
        if not name:
            return
        path = Path(name)
        if not path.suffix:
            path = path.with_suffix(kind.split("(*")[1].split(")")[0])
        try:
            export_report(report, path)
        except Exception as exc:
            self.show_error("Export failed", exc)
            return
        self.store.put("export_folder", str(path.parent))
        self.say(f"Exported {path}")

    def activate_session(self, session_id: int) -> None:
        self.session_id = session_id
        self.store.put("session", session_id)
        name = next((s.name for s in self.store.sessions() if s.id == session_id), "")
        self.active.setText(f"Saving to: {name}")
        self.sessions.refresh()

    def prepare_scan(self, target: str) -> None:
        self.recon.target.setText(target)
        self.show_workspace("Recon")
        self.recon.target.setFocus()

    def show_workspace(self, name: str) -> None:
        self.tabs.setCurrentIndex(WORKSPACES.index(name))

    # -- commands ----------------------------------------------------------------------------
    def _scanner(self) -> ScanWorkspace:
        in_lab = self.tabs.currentWidget() is self.sandbox
        return self.sandbox.scanner if in_lab else self.recon

    def _start(self) -> None:
        if self.tabs.currentWidget() is self.traffic:
            self.traffic.start_capture()
            return
        scanner = self._scanner()
        if scanner is self.sandbox.scanner:
            self.sandbox.tabs.setCurrentWidget(scanner)
        else:
            self.show_workspace("Recon")
        scanner.start()

    def _stop(self) -> None:
        self.traffic.stop_capture()
        self.recon.stop()
        self.sandbox.scanner.stop()

    def _focus_target(self) -> None:
        scanner = self._scanner()
        if scanner is self.recon:
            self.show_workspace("Recon")
        else:
            self.sandbox.tabs.setCurrentWidget(scanner)
        scanner.target.setFocus()
        scanner.target.selectAll()

    def _focus_filter(self) -> None:
        current = self.tabs.currentWidget()
        if current is self.traffic:
            self.traffic.filter.setFocus()
        elif current is self.sessions:
            self.sessions.runs.search.setFocus()
        else:
            table = self._scanner().tabs.currentWidget()
            if hasattr(table, "search"):
                table.search.setFocus()

    def _open_capture(self) -> None:
        self.show_workspace("Traffic")
        self.traffic.open_dialog()

    def _export_current(self) -> None:
        report = self._scanner().report
        if report is None:
            self.say("There are no results to export.")
        else:
            self.export_report({**report})

    def _open_host(self, address: str) -> None:
        report = self.topology.report
        if report:
            scanner = self.sandbox.scanner if report.get("synthetic") else self.recon
            self.show_workspace("Sandbox" if report.get("synthetic") else "Recon")
            if scanner is self.sandbox.scanner:
                self.sandbox.tabs.setCurrentWidget(scanner)
            scanner.select_host(address)

    def toggle_theme(self) -> None:
        dark = not theme.is_dark()
        self.store.put("dark", dark)
        app = QApplication.instance()
        assert isinstance(app, QApplication)
        theme.apply(app, dark)
        self._render_answer()
        self.topology.redraw()

    def _shortcuts(self) -> None:
        lines = []
        for action in self.findChildren(QAction):
            if not action.shortcut().isEmpty() and action.text() and action.text() != "Copy":
                keys = action.shortcut().toString(QKeySequence.SequenceFormat.NativeText)
                lines.append(
                    f"<tr><td style='padding-right:24px'>{esc(action.text())}</td><td>{esc(keys)}</td></tr>"
                )
        QMessageBox.information(self, "Keyboard shortcuts", f"<table>{''.join(lines)}</table>")

    def _about(self) -> None:
        QMessageBox.about(
            self, "About ProbeQuill",
            f"<b>ProbeQuill {__version__}</b><p>Network reconnaissance, packet analysis and hands-on security labs.</p>"
            "<p>MIT licence. Uses Qt (PySide6) under the LGPLv3.</p><p>Test only systems you own or are authorized to assess.</p>",
        )  # fmt: skip

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Give narrow windows back to the workspace; the guide returns when there is room."""
        super().resizeEvent(event)
        narrow = self.width() < NARROW
        if narrow and not self._narrow:
            self._guide_was_open = not self.guide_dock.isHidden()
            self.guide_dock.hide()
        elif not narrow and self._narrow and self._guide_was_open:
            self.guide_dock.show()
        self._narrow = narrow

    def closeEvent(self, event: QCloseEvent) -> None:
        running = [s.job for s in (self.recon, self.sandbox.scanner) if s.job is not None]
        if (
            running
            and QMessageBox.question(
                self, "Scan in progress", "Stop the scan and quit? Its results will not be saved."
            )
            != QMessageBox.StandardButton.Yes
        ):
            event.ignore()
            return
        self.traffic.shutdown()
        for job in running:
            job.cancel.set()
            job.wait(3)
        self.sessions._save_notes()
        self.store.put("geometry", self.saveGeometry().toBase64().toStdString())
        self.store.put("layout", self.saveState().toBase64().toStdString())
        self.sandbox.network.close()
        event.accept()


def _icon() -> QIcon:
    return QIcon(str(Path(__file__).with_name("icon.png")))


class OpenFileFilter(QObject):
    """Receives captures opened from Finder ("Open With", or dropped on the Dock icon)."""

    opened = Signal(str)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if isinstance(event, QFileOpenEvent) and event.file():
            self.opened.emit(event.file())
            return True
        return super().eventFilter(watched, event)


def install_crash_handler(window: MainWindow) -> None:
    """Log unexpected errors and tell the user, instead of failing silently."""

    def handle(kind: type[BaseException], value: BaseException, trace: Any) -> None:
        if issubclass(kind, KeyboardInterrupt):
            QApplication.quit()
            return
        log.error("Unexpected error: %s", value, exc_info=(kind, value, trace))
        traceback.print_exception(kind, value, trace)
        window.show_error(
            "Unexpected error",
            RuntimeError(
                f"{kind.__name__}: {value}. Details are in the log (File > Show data folder)"
            ),
        )

    sys.excepthook = handle


def main(arguments: list[str] | None = None) -> int:
    """Start the desktop application. A capture or report path may be given as an argument."""
    arguments = sys.argv[1:] if arguments is None else arguments
    QApplication.setApplicationName("ProbeQuill")
    QApplication.setApplicationVersion(__version__)
    app = QApplication.instance() or QApplication(["ProbeQuill"])
    assert isinstance(app, QApplication)
    app.setWindowIcon(_icon())
    store = Store()
    panel = configure_logging(store.directory)
    system_dark = app.styleHints().colorScheme() != Qt.ColorScheme.Light
    theme.apply(app, bool(store.get("dark", system_dark)))
    window = MainWindow(store, panel)
    install_crash_handler(window)
    window.show()
    log.info("ProbeQuill %s started", __version__)
    if "--self-test" in arguments:
        return self_test(window)

    def open_path(name: str) -> None:
        path = Path(name)
        if path.suffix.lower() in (".pcap", ".pcapng", ".cap") and path.is_file():
            window.show_workspace("Traffic")
            window.traffic.open_file(path)

    for argument in arguments:
        open_path(argument)
    finder = OpenFileFilter()
    finder.opened.connect(open_path)
    app.installEventFilter(finder)
    code = app.exec()
    store.close()
    return code


def self_test(window: MainWindow) -> int:
    """Exercise the packaged application without user input. Used to verify release builds."""
    import tempfile

    from probequill.config import ScanOptions
    from probequill.packets.analysis import detect
    from probequill.packets.dissect import dissect
    from probequill.sandbox.network import assess_lab
    from probequill.sandbox.traffic import CAPTURES

    options = ScanOptions(services=True, web=True, tls=True, timeout=0.5)
    report = assess_lab(window.sandbox.network, ["192.0.2.10"], options).to_dict()
    window.sandbox.scanner.show_report(report)
    alerts = detect([dissect(p) for p in CAPTURES["incident"][1]()])
    with tempfile.TemporaryDirectory() as folder:
        pdf = Path(folder) / "report.pdf"
        export_report(report, pdf)
        size = pdf.stat().st_size
    result = {
        "version": __version__, "frozen": bool(getattr(sys, "frozen", False)), "findings": len(report["findings"]),
        "alerts": len(alerts), "pdf_bytes": size, "icon": not _icon().isNull(), "data": os.fspath(window.store.directory),
    }  # fmt: skip
    print(json.dumps(result))
    window.close()
    return 0 if result["findings"] and result["alerts"] == 3 and size > 1000 else 1


if __name__ == "__main__":
    sys.exit(main())
