"""Saved investigations: notes, run history, comparison, import and export."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QInputDialog,
    QMessageBox,
    QPlainTextEdit,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from probequill.compare import compare_reports
from probequill.errors import ProbeQuillError, ReportError, UsageError
from probequill.fsutil import open_private
from probequill.gui import theme
from probequill.gui.widgets import Column, RecordTable, button, label, row
from probequill.interop import import_nmap_xml
from probequill.pdf import write_pdf
from probequill.reporting import export_findings_csv, export_ports_csv, export_xml, render_html
from probequill.schema import load_report
from probequill.store import RunRow, SessionRow

if TYPE_CHECKING:
    from probequill.gui.main import MainWindow

EXPORTS = "PDF report (*.pdf);;HTML report (*.html);;JSON data (*.json);;Ports CSV (*.csv);;Findings CSV (*.findings.csv);;XML (*.xml)"


def export_report(report: dict[str, Any], path: Path) -> None:
    """Write ``report`` in the format implied by the file name."""
    import json

    name = path.name.lower()
    if name.endswith(".pdf"):
        write_pdf(report, path)
        return
    renderers: dict[str, Callable[[dict[str, Any]], str]] = {
        ".findings.csv": export_findings_csv,
        ".csv": export_ports_csv,
        ".html": render_html,
        ".xml": export_xml,
        ".json": lambda data: json.dumps(data, indent=2, ensure_ascii=False, default=str),
    }
    for suffix, render in renderers.items():
        if name.endswith(suffix):
            text = render(report)
            with open_private(path, "w", newline="") as handle:
                handle.write(text)
            return
    raise UsageError("Choose a file name ending in .pdf, .html, .json, .csv or .xml")


def import_report(path: Path) -> dict[str, Any]:
    """Load a ProbeQuill JSON report or Nmap XML file."""
    if path.suffix.lower() == ".xml":
        return import_nmap_xml(path)
    return load_report(path)


class CompareDialog(QDialog):
    def __init__(self, parent: QWidget, result: dict[str, Any], before: str, after: str) -> None:
        super().__init__(parent)
        self.setWindowTitle("Compare runs")
        self.resize(860, 480)
        tint = {
            "New": "high",
            "Opened": "high",
            "Resolved": "good",
            "Closed": "good",
            "Not rechecked": "medium",
        }
        rows: list[tuple[str, str, str, str]] = []
        for title, items in (("New", result["findings"]["new"]), ("Resolved", result["findings"]["resolved"]),
                             ("Changed", result["findings"]["changed"]), ("Not rechecked", result["findings"]["unverified"])):  # fmt: skip
            rows += [
                (
                    title,
                    "Finding",
                    f"{f['asset']}:{f['port'] or ''}",
                    f"{f['title']} ({f['severity']})",
                )
                for f in items
            ]
        for title, items in (
            ("Opened", result["ports"]["opened"]),
            ("Closed", result["ports"]["no_longer_open"]),
            ("Not rechecked", result["ports"]["not_rechecked"]),
        ):
            for p in items:
                unsure = title == "Closed" and p.get("now") != "closed"
                rows.append(
                    (
                        "Not rechecked" if unsure else title,
                        "Port",
                        p["address"],
                        f"{p['port']}/tcp" + (f" now {p['now']}" if unsure else ""),
                    )
                )
        for s in result["services"]["changed"]:
            old, new = (" ".join(str(v) for v in s[k].values() if v) for k in ("before", "after"))
            rows.append(("Changed", "Service", f"{s['address']}:{s['port']}", f"{old} → {new}"))
        rows += [("New", "Host", a, "Only in the newer run") for a in result["hosts"]["new"]]
        rows += [
            ("Not rechecked", "Host", a, "Only in the older run")
            for a in result["hosts"]["missing"]
        ]
        self.table = RecordTable(
            [
                Column("Change", lambda r: r[0], 110, color=lambda r: tint.get(r[0])),
                Column("Kind", lambda r: r[1], 70),
                Column("Where", lambda r: r[2], 190, mono=True),
                Column("Detail", lambda r: r[3], 400),
            ],
            "Both runs show the same ports, services and findings.",
        )
        self.table.set_rows(rows)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(row(label(f"Before: {before}    After: {after}"), 1))
        layout.addWidget(self.table)
        layout.addLayout(
            row(
                label(
                    "“Resolved” means the newer run repeated the check and the problem was gone.",
                    "muted",
                ),
                1,
                button("Close", self.accept),
            )
        )


class SessionsWorkspace(QWidget):
    def __init__(self, main: MainWindow) -> None:
        super().__init__()
        self.main = main
        self.sessions = RecordTable(
            [
                Column(
                    "Investigation",
                    lambda s: s.name + ("  (active)" if s.id == main.session_id else ""),
                    190,
                ),
                Column("Runs", lambda s: s.runs, 46, right=True),
                Column("Created", lambda s: s.created[:10], 90),
            ],
            search=False,
        )
        self.sessions.selected.connect(self._show)
        self.sessions.activated.connect(lambda s: self.main.activate_session(s.id))
        self.runs = RecordTable(
            [
                Column("Started (UTC)", lambda r: r.started[:19].replace("T", " "), 156, mono=True),
                Column("Type", lambda r: r.command, 80),
                Column("Targets", lambda r: r.targets, 220, mono=True),
                Column("Hosts", lambda r: r.hosts, 50, right=True),
                Column("Findings", lambda r: r.findings, 64, right=True),
                Column("Status", lambda r: r.status, 84),
                Column(
                    "Source",
                    lambda r: "Simulated lab" if r.synthetic else "Network",
                    90,
                    color=lambda r: "medium" if r.synthetic else None,
                ),
            ],
            "Runs you start are saved in the active investigation.",
        )
        self.runs.activated.connect(self._open)
        self.runs.extra_actions = [
            ("Open", self._open),
            ("Export…", self._export),
            ("Delete run…", self._delete_run),
        ]
        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("Notes: authorization reference, contacts, observations")
        self.notes.setAccessibleName("Investigation notes")
        self._shown: int | None = None
        self._save_timer = QTimer(self, interval=600, singleShot=True)
        self._save_timer.timeout.connect(self._save_notes)
        self.notes.textChanged.connect(self._save_timer.start)

        left = QWidget()
        side = QVBoxLayout(left)
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(0)
        side.addLayout(
            row(button("New…", self._new), button("Make active", self._activate, "New runs are saved in the active investigation"),
                button("Rename…", self._rename), button("Delete…", self._delete), 1)
        )  # fmt: skip
        side.addWidget(self.sessions)
        right = QWidget()
        main_column = QVBoxLayout(right)
        main_column.setContentsMargins(0, 0, 0, 0)
        main_column.setSpacing(0)
        main_column.addLayout(
            row(button("Open", lambda: self._with_run(self._open), primary=True), button("Compare selected", self._compare, "Select two runs"),
                button("Export…", lambda: self._with_run(self._export)), button("Import…", self.import_dialog, "ProbeQuill JSON or Nmap XML"), 1)
        )  # fmt: skip
        stack = QSplitter(Qt.Orientation.Vertical)
        stack.addWidget(self.runs)
        stack.addWidget(self.notes)
        stack.setSizes([420, 150])
        main_column.addWidget(stack)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(left)
        split.addWidget(right)
        split.setSizes([390, 780])
        split.setChildrenCollapsible(False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(split)

    def refresh(self) -> None:
        self._save_notes()
        chosen = self._shown or self.main.session_id
        rows = self.main.store.sessions()
        self.sessions.set_rows(rows)
        if not self.sessions.select_record(lambda s: s.id == chosen):
            self.sessions.select_record(lambda s: s.id == self.main.session_id)

    def _show(self, session: SessionRow) -> None:
        if self._shown != session.id:
            self._save_notes()
            self._shown = session.id
            self.notes.blockSignals(True)
            self.notes.setPlainText(session.notes)
            self.notes.blockSignals(False)
        self.runs.set_rows(self.main.store.runs(session.id))

    def _save_notes(self) -> None:
        self._save_timer.stop()
        if self._shown is not None:
            self.main.store.update_session(self._shown, notes=self.notes.toPlainText())

    def _new(self) -> None:
        name, ok = QInputDialog.getText(self, "New investigation", "Name")
        if ok and name.strip():
            self._save_notes()
            self._shown = self.main.store.create_session(name)
            self.main.activate_session(self._shown)

    def _activate(self) -> None:
        session = self.sessions.current()
        if session:
            self.main.activate_session(session.id)

    def _rename(self) -> None:
        session = self.sessions.current()
        if session:
            name, ok = QInputDialog.getText(self, "Rename investigation", "Name", text=session.name)
            if ok:
                self.main.store.update_session(session.id, name=name)
                self.main.activate_session(self.main.session_id)

    def _confirm(self, title: str, text: str) -> bool:
        return QMessageBox.question(self, title, text) == QMessageBox.StandardButton.Yes

    def _delete(self) -> None:
        session = self.sessions.current()
        if session and self._confirm(
            "Delete investigation",
            f"Delete '{session.name}', its notes and {session.runs} run(s)? This cannot be undone.",
        ):
            self._shown = None
            self.main.store.delete_session(session.id)
            remaining = self.main.store.sessions()
            keep = next((s.id for s in remaining if s.id == self.main.session_id), None)
            self.main.activate_session(
                keep
                or (remaining[0].id if remaining else self.main.store.create_session("Default"))
            )

    def _delete_run(self, run: RunRow) -> None:
        if self._confirm("Delete run", "Delete this run? This cannot be undone."):
            self.main.store.delete_run(run.id)
            self.refresh()

    def _with_run(self, action: Any) -> None:
        run = self.runs.current()
        if run is None:
            self.main.say("Select a run first.")
        else:
            action(run)

    def _open(self, run: RunRow) -> None:
        self.main.open_report(self.main.store.load_run(run.id))

    def _export(self, run: RunRow) -> None:
        self.main.export_report(self.main.store.load_run(run.id))

    def _compare(self) -> None:
        picked = sorted(
            (self.runs.record(i) for i in self.runs.view.selectionModel().selectedRows()),
            key=lambda r: r.id,
        )
        if len(picked) != 2:
            self.main.say("Select exactly two runs to compare (Ctrl/Cmd-click).")
            return
        if picked[0].synthetic != picked[1].synthetic:
            self.main.show_error(
                "Cannot compare", UsageError("One run is simulated and the other is real")
            )
            return
        before, after = (self.main.store.load_run(r.id) for r in picked)
        CompareDialog(
            self, compare_reports(before, after), picked[0].started[:19], picked[1].started[:19]
        ).exec()

    def import_dialog(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Import results", "", "Reports (*.json *.xml)")
        if not name:
            return
        try:
            report = import_report(Path(name))
            self.main.store_run(report)
        except (ProbeQuillError, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            self.main.show_error(
                "Cannot import file",
                exc
                if isinstance(exc, ProbeQuillError)
                else ReportError(f"The file is not a valid report: {exc}"),
            )
            return
        self.main.open_report(report)


__all__ = ["CompareDialog", "SessionsWorkspace", "export_report", "import_report", "theme"]
