"""Sandbox workspace: exercises, the simulated network's state, and a scanner bound to it."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from probequill.gui import theme
from probequill.gui.recon import ScanWorkspace
from probequill.gui.widgets import Column, RecordTable, button, label, row
from probequill.sandbox.exercises import EXERCISES, LEVELS, Exercise, Question, check_answer
from probequill.sandbox.network import DNS_ADDRESS, FIXES, LAB_DOMAIN, LAB_NETWORK, LabNetwork
from probequill.sandbox.traffic import CAPTURES
from probequill.store import QuestionProgress

if TYPE_CHECKING:
    from probequill.gui.main import MainWindow


class ExercisePage(QScrollArea):
    """Briefing, steps and graded questions for one exercise."""

    def __init__(self, sandbox: SandboxWorkspace, exercise: Exercise) -> None:
        super().__init__()
        self.sandbox, self.exercise = sandbox, exercise
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        outer = row(margins=(18, 14, 18, 18))
        layout = QVBoxLayout()
        layout.setSpacing(8)
        outer.addLayout(layout, 10)
        outer.addStretch(1)
        body.setLayout(outer)
        body.setMaximumWidth(820)
        title = label(exercise.title, "heading")
        font = title.font()
        font.setPointSize(font.pointSize() + 3)
        title.setFont(font)
        layout.addWidget(title)
        layout.addWidget(
            label(
                f"{exercise.level}, about {exercise.minutes} minutes. Security+ SY0-701: {exercise.objective}",
                "muted",
                True,
            )
        )
        layout.addWidget(label(exercise.briefing, wrap=True))
        layout.addWidget(label("Steps", "heading"))
        for number, step in enumerate(exercise.steps, 1):
            layout.addWidget(label(f"{number}.  {step}", wrap=True))
        if exercise.capture:
            action = button("Open capture in Traffic", self._open_capture, primary=True)
        else:
            action = button("Open lab scanner", self._open_scanner, primary=True)
        layout.addLayout(
            row(
                action,
                button("Restart exercise", self._restart, "Clear your answers for this exercise"),
                1,
                margins=(0, 4, 0, 8),
            )
        )
        layout.addWidget(label("Questions", "heading"))
        for question in exercise.questions:
            self._question(layout, question)
        layout.addStretch()
        self.setWidget(body)

    def _question(self, layout: QVBoxLayout, question: Question) -> None:
        done = self.sandbox.progress().get((self.exercise.exercise_id, question.question_id))
        layout.addWidget(label(question.prompt, wrap=True))
        answer = QLineEdit()
        answer.setFixedWidth(300)
        answer.setAccessibleName(question.prompt)
        answer.setVisible(question.needs_fix is None)
        feedback = label("", wrap=True)
        feedback.setContentsMargins(0, 0, 0, 8)
        check = QPushButton("Check" if question.needs_fix is None else "Check lab state")
        hint = QPushButton("Hint")

        def solved(text: str) -> None:
            feedback.setText(text)
            feedback.setStyleSheet(f"color: {theme.hex_color('good')}")
            answer.setReadOnly(True)
            check.setEnabled(False)
            hint.setEnabled(False)

        def grade() -> None:
            if question.needs_fix is None and not answer.text().strip():
                return
            correct = check_answer(question, answer.text(), self.sandbox.network.fixes)
            self.sandbox.main.store.record_attempt(
                self.exercise.exercise_id, question.question_id, correct
            )
            if correct:
                solved(f"Correct. {question.explanation}")
            else:
                feedback.setText(
                    "The fix is not applied yet."
                    if question.needs_fix
                    else "Not yet. Check the evidence again, or use the hint."
                )
                feedback.setStyleSheet(f"color: {theme.hex_color('medium')}")
            self.sandbox.refresh_progress()

        def reveal() -> None:
            self.sandbox.main.store.record_hint(self.exercise.exercise_id, question.question_id)
            feedback.setText(f"Hint: {question.hint}")
            feedback.setStyleSheet(f"color: {theme.hex_color('muted')}")

        check.clicked.connect(grade)
        answer.returnPressed.connect(grade)
        hint.clicked.connect(reveal)
        layout.addLayout(row(answer, check, hint, 1, margins=(0, 0, 0, 0)))
        layout.addWidget(feedback)
        if done and done.solved:
            if question.answers:
                answer.setText(question.answers[0])
            solved(f"Solved. {question.explanation}")

    def _open_capture(self) -> None:
        name = str(self.exercise.capture)
        self.sandbox.main.traffic.load_packets(
            f"Lab: {CAPTURES[name][0]}", CAPTURES[name][1](), simulated=True
        )
        self.sandbox.main.show_workspace("Traffic")

    def _open_scanner(self) -> None:
        self.sandbox.scanner.target.setText(self.exercise.target or LAB_NETWORK)
        self.sandbox.tabs.setCurrentWidget(self.sandbox.scanner)

    def _restart(self) -> None:
        self.sandbox.main.store.reset_progress(self.exercise.exercise_id)
        self.sandbox.refresh_progress()
        self.sandbox.show_exercise(self.exercise)


class SandboxWorkspace(QWidget):
    def __init__(self, main: MainWindow) -> None:
        super().__init__()
        self.main = main
        self.network = LabNetwork(set(main.store.get("lab_fixes", [])))
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.tabs)
        self.scanner = ScanWorkspace(main, self.network)
        self.tabs.addTab(self._exercises(), "Exercises")
        self.tabs.addTab(self.scanner, "Lab scanner")
        self.tabs.addTab(self._state(), "Lab network")
        self.refresh_progress()
        self.list.select_record(lambda e: e is EXERCISES[0])

    def progress(self) -> dict[tuple[str, str], QuestionProgress]:
        return self.main.store.progress()

    # -- exercises ---------------------------------------------------------------------------
    def _solved(self, exercise: Exercise) -> int:
        found = self.main.store.progress()
        keys = ((exercise.exercise_id, q.question_id) for q in exercise.questions)
        return sum(1 for k in keys if k in found and found[k].solved)

    def _exercises(self) -> QWidget:
        self.list = RecordTable(
            [
                Column("Exercise", lambda e: e.title, 208),
                Column("Level", lambda e: e.level, 88, lambda e: LEVELS.index(e.level)),
                Column("Type", lambda e: {"network": "Scanning", "packets": "Packets"}[e.kind], 70),
                Column("Solved", lambda e: f"{self._solved(e)}/{len(e.questions)}", 56, self._solved,
                       lambda e: "good" if self._solved(e) == len(e.questions) else None),
            ],
            search=False,
        )  # fmt: skip
        self.list.selected.connect(self.show_exercise)
        self.total = label("", "muted")
        side = QWidget()
        column = QVBoxLayout(side)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        column.addLayout(row(self.total, 1, button("Reset all progress", self._reset_progress)))
        column.addWidget(self.list)
        self.split = QSplitter(Qt.Orientation.Horizontal)
        self.split.addWidget(side)
        self.split.addWidget(QWidget())
        self.split.setSizes([470, 700])
        self.split.setChildrenCollapsible(False)
        return self.split

    def show_exercise(self, exercise: Exercise) -> None:
        old = self.split.widget(1)
        sizes = self.split.sizes()
        self.split.replaceWidget(1, ExercisePage(self, exercise))
        if old is not None:
            old.deleteLater()
        self.split.setSizes(sizes)

    def refresh_progress(self) -> None:
        found = self.main.store.progress()
        solved = sum(p.solved for p in found.values())
        unaided = sum(p.solved and not p.hinted for p in found.values())
        every = sum(len(e.questions) for e in EXERCISES)
        self.total.setText(f"{solved} of {every} questions solved, {unaided} without hints")
        if not self.list.model.rows:
            self.list.set_rows(EXERCISES)
        self.list.view.viewport().update()

    def _reset_progress(self) -> None:
        question = "Clear all answers and progress? This cannot be undone."
        if QMessageBox.question(self, "Reset progress", question) == QMessageBox.StandardButton.Yes:
            self.main.store.reset_progress()
            self.refresh_progress()
            self.show_exercise(self.list.current() or EXERCISES[0])

    # -- lab state ---------------------------------------------------------------------------
    def _state(self) -> QWidget:
        self.machines = RecordTable(
            [
                Column("Address", lambda h: h.address, 100, mono=True),
                Column("Name", lambda h: h.name, 80),
                Column("System", lambda h: h.system, 130),
                Column("Role", lambda h: h.role, 200),
            ],
            search=False,
        )
        self.machines.set_rows(list(self.network.hosts.values()))
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(6)
        layout.addWidget(label("Remediation", "heading"))
        layout.addWidget(
            label(
                "Apply a fix, run the lab scanner again, then compare both runs in Sessions.",
                "muted",
                True,
            )
        )
        self.checks: dict[str, QCheckBox] = {}
        for fix in FIXES:
            box = QCheckBox(f"{fix.title} ({fix.address})")
            box.setToolTip(fix.effect)
            box.setChecked(fix.fix_id in self.network.fixes)
            box.toggled.connect(self._changed)
            self.checks[fix.fix_id] = box
            layout.addWidget(box)
        layout.addSpacing(10)
        layout.addWidget(label("Snapshots", "heading"))
        self.snapshots = QComboBox()
        self.snapshots.setAccessibleName("Snapshot")
        layout.addWidget(self.snapshots)
        layout.addLayout(
            row(button("Save snapshot…", self._save_snapshot), button("Restore", self._restore), button("Delete", self._delete_snapshot), 1,
                button("Reset lab", lambda: self.set_fixes(set()), "Return every host to its original, vulnerable state"), margins=(0, 0, 0, 0))
        )  # fmt: skip
        layout.addSpacing(10)
        layout.addWidget(label("Isolation", "heading"))
        about: QLabel = label(
            f"The lab runs inside ProbeQuill. It opens no network ports, and its scanner cannot create real connections. "
            f"Addresses use {LAB_NETWORK}, a range reserved for documentation. Names end in {LAB_DOMAIN} and resolve only here. "
            f"To practise DNS analysis, open Network and choose the lab DNS server ({DNS_ADDRESS}).", "muted", True,
        )  # fmt: skip
        layout.addWidget(about)
        layout.addStretch()
        self._load_snapshots()
        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self.machines)
        split.addWidget(panel)
        split.setSizes([560, 560])
        return split

    def _changed(self) -> None:
        self.network.apply({k for k, box in self.checks.items() if box.isChecked()})
        self.main.store.put("lab_fixes", sorted(self.network.fixes))

    def set_fixes(self, fixes: set[str]) -> None:
        for key, box in self.checks.items():
            box.blockSignals(True)
            box.setChecked(key in fixes)
            box.blockSignals(False)
        self._changed()
        self.main.say(f"Lab updated: {len(self.network.fixes)} of {len(FIXES)} fixes applied")

    def _load_snapshots(self) -> None:
        self.snapshots.clear()
        for name, created, fixes in self.main.store.snapshots():
            self.snapshots.addItem(
                f"{name} ({len(fixes)} fixes, {created[:10]})", (name, sorted(fixes))
            )

    def _save_snapshot(self) -> None:
        name, ok = QInputDialog.getText(self, "Save snapshot", "Snapshot name")
        if ok and name.strip():
            self.main.store.save_snapshot(name, self.network.fixes)
            self._load_snapshots()

    def _restore(self) -> None:
        data = self.snapshots.currentData()
        if data:
            self.set_fixes(set(data[1]) & set(self.checks))

    def _delete_snapshot(self) -> None:
        data = self.snapshots.currentData()
        if (
            data
            and QMessageBox.question(self, "Delete snapshot", f"Delete the snapshot '{data[0]}'?")
            == QMessageBox.StandardButton.Yes
        ):
            self.main.store.delete_snapshot(data[0])
            self._load_snapshots()
