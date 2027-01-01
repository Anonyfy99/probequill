"""Colours, type and Qt style sheet for the light and dark themes.

Colour carries meaning only for severity and state, always next to a text label. One accent marks
selection and the primary action.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

DARK = {
    "window": "#1d2023", "base": "#16181b", "raised": "#26292d", "line": "#363a40", "text": "#dfe2e6",
    "muted": "#9aa1a9", "accent": "#4c9a8f", "accent_text": "#ffffff", "select": "#2b4a47",
    "critical": "#ff6b6b", "high": "#f2855c", "medium": "#dcae4b", "low": "#7fb0dd",
    "informational": "#9aa1a9", "good": "#6fbf87", "warn_bg": "#3a3122", "warn_text": "#ecca86",
}  # fmt: skip
LIGHT = {
    "window": "#eef0f1", "base": "#ffffff", "raised": "#e3e6e8", "line": "#c6cbd0", "text": "#1c2024",
    "muted": "#5a636c", "accent": "#1f6f66", "accent_text": "#ffffff", "select": "#cfe5e1",
    "critical": "#b3201f", "high": "#b04a17", "medium": "#876000", "low": "#25659c",
    "informational": "#5a636c", "good": "#24733d", "warn_bg": "#fbf0d4", "warn_text": "#664a00",
}  # fmt: skip

_CHECK = Path(__file__).with_name("check.svg").as_posix()
_current = DARK


def color(name: str) -> QColor:
    return QColor(_current[name])


def hex_color(name: str) -> str:
    return _current[name]


def is_dark() -> bool:
    return _current is DARK


def mono(size: int = 0) -> QFont:
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setPointSize(size or max(10, QApplication.font().pointSize() - 1))
    return font


def _sheet(c: dict[str, str]) -> str:
    return f"""
QToolTip {{ background: {c["raised"]}; color: {c["text"]}; border: 1px solid {c["line"]}; padding: 3px; }}
QMainWindow::separator {{ background: {c["line"]}; width: 1px; height: 1px; }}
QSplitter::handle {{ background: {c["line"]}; }}
QSplitter::handle:horizontal {{ width: 1px; }} QSplitter::handle:vertical {{ height: 1px; }}
QTabWidget::pane {{ border: 0; border-top: 1px solid {c["line"]}; }}
QTabBar {{ qproperty-drawBase: 0; }}
QTabBar::tab {{ background: transparent; color: {c["muted"]}; padding: 5px 11px; border: 0;
  border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {c["text"]}; border-bottom-color: {c["accent"]}; }}
QTabBar::tab:hover {{ color: {c["text"]}; }}
QTabBar::tab:focus {{ color: {c["text"]}; background: {c["raised"]}; }}
QTabBar#workspaces::tab {{ padding: 8px 16px; font-weight: 600; }}
QHeaderView::section {{ background: {c["raised"]}; color: {c["muted"]}; border: 0;
  border-right: 1px solid {c["line"]}; border-bottom: 1px solid {c["line"]}; padding: 3px 6px; }}
QTableView, QTreeView, QListView, QPlainTextEdit, QTextBrowser, QTextEdit {{ background: {c["base"]};
  color: {c["text"]}; border: 0; selection-background-color: {c["select"]};
  selection-color: {c["text"]}; gridline-color: {c["line"]}; }}
QTableView::item, QTreeView::item, QListView::item {{ padding: 1px 4px; }}
QLineEdit {{ background: {c["base"]}; color: {c["text"]}; border: 1px solid {c["line"]};
  border-radius: 3px; padding: 3px 6px; min-height: 18px; selection-background-color: {c["select"]};
  selection-color: {c["text"]}; }}
QLineEdit:focus {{ border-color: {c["accent"]}; }}
QLineEdit[state="bad"] {{ border-color: {c["critical"]}; }}
QLineEdit[state="good"] {{ border-color: {c["good"]}; }}
QComboBox, QSpinBox {{ min-height: 24px; }}
QCheckBox::indicator, QTableView::indicator {{ width: 13px; height: 13px; border: 1px solid {c["muted"]};
  border-radius: 2px; background: {c["base"]}; }}
QCheckBox::indicator:checked {{ background: {c["accent"]}; border-color: {c["accent"]}; image: url({_CHECK}); }}
QCheckBox::indicator:focus {{ border-color: {c["accent"]}; }}
QScrollBar:vertical {{ background: {c["base"]}; width: 11px; margin: 0; }}
QScrollBar:horizontal {{ background: {c["base"]}; height: 11px; margin: 0; }}
QScrollBar::handle {{ background: {c["line"]}; border-radius: 3px; margin: 2px; min-height: 28px; min-width: 28px; }}
QScrollBar::handle:hover {{ background: {c["muted"]}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QComboBox QAbstractItemView {{ background: {c["base"]}; color: {c["text"]}; border: 1px solid {c["line"]}; }}
QPushButton {{ background: {c["raised"]}; color: {c["text"]}; border: 1px solid {c["line"]};
  border-radius: 3px; padding: 4px 12px; min-height: 18px; }}
QPushButton:hover {{ border-color: {c["muted"]}; }}
QPushButton:focus {{ border-color: {c["accent"]}; }}
QPushButton:disabled {{ color: {c["muted"]}; background: {c["window"]}; }}
QPushButton[primary="true"] {{ background: {c["accent"]}; color: {c["accent_text"]}; border-color: {c["accent"]}; }}
QPushButton[primary="true"]:disabled {{ background: {c["raised"]}; color: {c["muted"]}; border-color: {c["line"]}; }}
QLabel[role="muted"] {{ color: {c["muted"]}; }}
QLabel[role="heading"] {{ font-weight: 600; }}
QLabel[role="banner"] {{ background: {c["warn_bg"]}; color: {c["warn_text"]}; padding: 5px 10px; }}
QLabel[role="error"] {{ color: {c["critical"]}; }}
QDockWidget {{ color: {c["muted"]}; }}
QDockWidget::title {{ background: {c["raised"]}; padding: 4px 8px; }}
QStatusBar {{ border-top: 1px solid {c["line"]}; color: {c["muted"]}; }}
QStatusBar::item {{ border: 0; }}
QProgressBar {{ background: {c["base"]}; border: 1px solid {c["line"]}; border-radius: 3px; height: 12px;
  text-align: center; color: {c["text"]}; }}
QProgressBar::chunk {{ background: {c["accent"]}; }}
QGraphicsView {{ background: {c["base"]}; border: 0; }}
"""


def apply(app: QApplication, dark: bool) -> None:
    """Switch the whole application to one theme."""
    global _current
    _current = DARK if dark else LIGHT
    c = _current
    app.setStyle("Fusion")
    palette = QPalette()
    roles = QPalette.ColorRole
    for role, name in (
        (roles.Window, "window"), (roles.WindowText, "text"), (roles.Base, "base"),
        (roles.AlternateBase, "window"), (roles.Text, "text"), (roles.Button, "raised"),
        (roles.ButtonText, "text"), (roles.Highlight, "select"), (roles.HighlightedText, "text"),
        (roles.Link, "accent"), (roles.PlaceholderText, "muted"), (roles.ToolTipBase, "raised"),
        (roles.ToolTipText, "text"), (roles.Mid, "line"),
    ):  # fmt: skip
        palette.setColor(role, QColor(c[name]))
    for role in (roles.Text, roles.ButtonText, roles.WindowText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["muted"]))
    app.setPalette(palette)
    app.setStyleSheet(_sheet(c))
