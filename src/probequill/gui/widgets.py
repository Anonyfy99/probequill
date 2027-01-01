"""Reusable pieces: a sortable, filterable record table, background jobs, and a hex view."""

from __future__ import annotations

import csv
import io
import logging
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QItemSelectionModel,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    QPoint,
    QSortFilterProxyModel,
    Qt,
    Signal,
)
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QTableView,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from probequill.gui import theme
from probequill.reporting import _safe_cell

log = logging.getLogger(__name__)
Index = QModelIndex | QPersistentModelIndex
SORT_ROLE = Qt.ItemDataRole.UserRole + 1


@dataclass(frozen=True)
class Column:
    title: str
    text: Callable[[Any], Any]
    width: int = 0
    sort: Callable[[Any], Any] | None = None
    color: Callable[[Any], str | None] | None = None
    mono: bool = False
    right: bool = False


class RecordModel(QAbstractTableModel):
    """A list of arbitrary records described by :class:`Column` accessors."""

    def __init__(self, columns: Sequence[Column], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.columns = list(columns)
        self.rows: list[Any] = []

    def set_rows(self, rows: Sequence[Any]) -> None:
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def append_rows(self, rows: Sequence[Any]) -> None:
        if rows:
            first = len(self.rows)
            self.beginInsertRows(QModelIndex(), first, first + len(rows) - 1)
            self.rows.extend(rows)
            self.endInsertRows()

    def rowCount(self, parent: Index = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: Index = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = 0) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section].title
        return None

    def data(self, index: Index, role: int = 0) -> Any:
        if not index.isValid():
            return None
        row, column = self.rows[index.row()], self.columns[index.column()]
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            value = column.text(row)
            return "" if value is None else str(value)
        if role == SORT_ROLE:
            return (column.sort or column.text)(row)
        if role == Qt.ItemDataRole.ForegroundRole and column.color:
            name = column.color(row)
            return theme.color(name) if name else None
        if role == Qt.ItemDataRole.FontRole and column.mono:
            return theme.mono()
        if role == Qt.ItemDataRole.TextAlignmentRole and column.right:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None


class _Proxy(QSortFilterProxyModel):
    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.needle = ""

    def filterAcceptsRow(self, row: int, parent: Index) -> bool:
        if not self.needle:
            return True
        model = self.sourceModel()
        assert isinstance(model, RecordModel)
        record = model.rows[row]
        return any(self.needle in str(c.text(record)).lower() for c in model.columns)

    def lessThan(self, left: Index, right: Index) -> bool:
        a, b = left.data(SORT_ROLE), right.data(SORT_ROLE)
        if a is None or b is None:
            return a is None and b is not None
        try:
            return bool(a < b)
        except TypeError:
            return str(a) < str(b)


class RecordTable(QWidget):
    """Searchable, sortable table with copy and CSV support, and an empty-state message."""

    selected = Signal(object)
    activated = Signal(object)

    def __init__(self, columns: Sequence[Column], empty: str = "", search: bool = True) -> None:
        super().__init__()
        self.model = RecordModel(columns, self)
        self.proxy = _Proxy(self)
        self.proxy.setSourceModel(self.model)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.view.setShowGrid(False)
        self.view.setWordWrap(False)
        self.view.setTabKeyNavigation(False)
        self.view.verticalHeader().hide()
        self.view.verticalHeader().setDefaultSectionSize(22)
        self.view.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        header = self.view.horizontalHeader()
        header.setHighlightSections(False)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for position, column in enumerate(columns):
            if column.width:
                self.view.setColumnWidth(position, column.width)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._menu)
        self.view.selectionModel().currentRowChanged.connect(self._changed)
        self.view.doubleClicked.connect(lambda i: self.activated.emit(self.record(i)))
        copy = QAction("Copy", self.view)
        copy.setShortcut(QKeySequence.StandardKey.Copy)
        copy.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        copy.triggered.connect(self.copy)
        self.view.addAction(copy)
        self.extra_actions: list[tuple[str, Callable[[Any], None]]] = []

        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter rows")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(260)
        self.search.setMinimumWidth(70)
        self.search.textChanged.connect(self.set_filter)
        self.count = QLabel()
        self.count.setProperty("role", "muted")
        self.empty = QLabel(empty, self.view)
        self.empty.setProperty("role", "muted")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setWordWrap(True)
        self.empty.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        cover = QVBoxLayout(self.view.viewport())
        cover.addWidget(self.empty)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.bar = QHBoxLayout()
        self.bar.setContentsMargins(8, 5, 8, 5)
        self.bar.setSpacing(8)
        if search:
            self.bar.addWidget(self.search)
            self.bar.addWidget(self.count)
            self.bar.addStretch()
            layout.addLayout(self.bar)
        layout.addWidget(self.view)
        self._refresh()

    def record(self, index: Index) -> Any:
        return self.model.rows[self.proxy.mapToSource(index).row()]

    def set_rows(self, rows: Sequence[Any]) -> None:
        self.model.set_rows(rows)
        self._refresh()

    def append_rows(self, rows: Sequence[Any]) -> None:
        self.model.append_rows(rows)
        self._refresh()

    def set_filter(self, text: str) -> None:
        self.proxy.beginResetModel()
        self.proxy.needle = text.strip().lower()
        self.proxy.endResetModel()
        self._refresh()

    def _refresh(self) -> None:
        shown, total = self.proxy.rowCount(), len(self.model.rows)
        self.count.setText(f"{shown} of {total}" if shown != total else f"{total}")
        self.empty.setVisible(shown == 0)

    def current(self) -> Any | None:
        index = self.view.currentIndex()
        return self.record(index) if index.isValid() else None

    def select_record(self, match: Callable[[Any], bool]) -> bool:
        for row, record in enumerate(self.model.rows):
            if match(record):
                index = self.proxy.mapFromSource(self.model.index(row, 0))
                if index.isValid():
                    flags = QItemSelectionModel.SelectionFlag
                    self.view.selectionModel().setCurrentIndex(
                        index, flags.ClearAndSelect | flags.Rows
                    )
                    self.view.scrollTo(index, QAbstractItemView.ScrollHint.PositionAtCenter)
                    return True
        return False

    def _changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if current.isValid():
            self.selected.emit(self.record(current))

    def _rows_text(self, records: Sequence[Any], delimiter: str) -> str:
        out = io.StringIO()
        writer = csv.writer(out, delimiter=delimiter, lineterminator="\n")
        writer.writerow([c.title for c in self.model.columns])
        for record in records:
            writer.writerow([_safe_cell(c.text(record)) for c in self.model.columns])
        return out.getvalue()

    def csv(self) -> str:
        return self._rows_text(
            [self.record(self.proxy.index(i, 0)) for i in range(self.proxy.rowCount())], ","
        )

    def copy(self) -> None:
        picked = [self.record(i) for i in self.view.selectionModel().selectedRows()]
        if picked:
            QGuiApplication.clipboard().setText(self._rows_text(picked, "\t"))

    def _menu(self, point: QPoint) -> None:
        index = self.view.indexAt(point)
        if not index.isValid():
            return
        record = self.record(index)
        menu = QMenu(self)
        for title, action in self.extra_actions:
            menu.addAction(title, partial(action, record))
        if self.extra_actions:
            menu.addSeparator()
        cell = "" if index.data() is None else str(index.data())
        menu.addAction("Copy value", lambda: QGuiApplication.clipboard().setText(cell))
        menu.addAction("Copy selected rows", self.copy)
        menu.exec(self.view.viewport().mapToGlobal(point))


class Job(QObject):
    """Runs a function on a worker thread and reports back on the GUI thread."""

    done = Signal(object)
    failed = Signal(object)
    phase = Signal(str, int)
    advanced = Signal(int)

    def __init__(self, work: Callable[[Job], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.cancel = threading.Event()
        self._work = work
        self._thread = threading.Thread(target=self._main, daemon=True, name="pq-job")

    def start(self) -> Job:
        self._thread.start()
        return self

    def wait(self, seconds: float) -> None:
        self._thread.join(seconds)

    def _main(self) -> None:
        try:
            result = self._work(self)
        except Exception as exc:
            log.warning("Background job failed: %s", exc, exc_info=True)
            self._emit(self.failed, exc)
        else:
            self._emit(self.done, result)

    @staticmethod
    def _emit(signal: Any, value: Any) -> None:
        try:
            signal.emit(value)
        except RuntimeError:
            pass  # the window closed while the job was finishing


class EngineProgress:
    """Adapts ``engine.Progress`` to a :class:`Job`, batching ticks so the GUI stays responsive."""

    def __init__(self, job: Job) -> None:
        self.job = job
        self._lock = threading.Lock()
        self._held = 0
        self._step = 1

    def phase(self, name: str, total: int | None) -> None:
        self.flush()
        self._step = max(1, (total or 0) // 200)
        self.job.phase.emit(name, total or 0)

    def advance(self, amount: int = 1) -> None:
        with self._lock:
            self._held += amount
            if self._held < self._step:
                return
            held, self._held = self._held, 0
        self.job.advanced.emit(held)

    def flush(self) -> None:
        with self._lock:
            held, self._held = self._held, 0
        if held:
            self.job.advanced.emit(held)

    def log(self, message: str) -> None:
        log.info(message)


class HexView(QPlainTextEdit):
    """Offset, hexadecimal and text columns, with highlighting of a byte range."""

    LIMIT = 16_384

    def __init__(self) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFont(theme.mono())
        self._size = 0

    def show_bytes(self, data: bytes) -> None:
        data = data[: self.LIMIT]
        self._size = len(data)
        lines = []
        for offset in range(0, len(data), 16):
            chunk = data[offset : offset + 16]
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{offset:04x}  {chunk.hex(' '):<47}  {text}")
        self.setPlainText("\n".join(lines))

    def highlight(self, offset: int, length: int) -> None:
        marks: list[QTextEdit.ExtraSelection] = []
        end = min(offset + length, self._size)
        style = QTextCharFormat()
        style.setBackground(theme.color("accent"))
        style.setForeground(theme.color("accent_text"))
        for row in range(offset // 16, (end + 15) // 16):
            first, last = max(offset, row * 16) % 16, (min(end, row * 16 + 16) - 1) % 16
            block = self.document().findBlockByNumber(row)
            for start, stop in ((6 + first * 3, 8 + last * 3), (55 + first, 56 + last)):
                cursor = QTextCursor(block)
                cursor.setPosition(block.position() + start)
                cursor.setPosition(block.position() + stop, QTextCursor.MoveMode.KeepAnchor)
                mark = QTextEdit.ExtraSelection()
                mark.cursor, mark.format = cursor, style
                marks.append(mark)
        self.setExtraSelections(marks)
        if marks:
            view = QTextCursor(self.document().findBlockByNumber(offset // 16))
            self.setTextCursor(view)


def label(text: str, role: str = "", wrap: bool = False) -> QLabel:
    item = QLabel(text)
    if role:
        item.setProperty("role", role)
    item.setWordWrap(wrap)
    return item


def button(
    text: str, action: Callable[[], Any], tip: str = "", primary: bool = False
) -> QPushButton:
    item = QPushButton(text)
    item.clicked.connect(lambda: action())
    item.setToolTip(tip)
    item.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
    if primary:
        item.setProperty("primary", True)
    return item


def row(*items: QWidget | int, margins: tuple[int, int, int, int] = (8, 6, 8, 6)) -> QHBoxLayout:
    """Horizontal strip. An integer is a stretch factor."""
    layout = QHBoxLayout()
    layout.setContentsMargins(*margins)
    layout.setSpacing(6)
    for item in items:
        if isinstance(item, int):
            layout.addStretch(item)
        else:
            layout.addWidget(item)
    return layout
