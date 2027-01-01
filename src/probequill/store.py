"""Local persistence: investigations, runs, settings, lab progress and lab snapshots.

One SQLite file in the user's application-data directory (0600 inside a 0700 folder). Nothing is
sent anywhere, and no credentials are stored because ProbeQuill never collects any.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from probequill.errors import ReportError, UsageError
from probequill.fsutil import open_private, private_dir
from probequill.models import timestamp
from probequill.schema import normalize

DB_VERSION = 1
_SCHEMA = """
CREATE TABLE sessions(id INTEGER PRIMARY KEY, name TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL);
CREATE TABLE runs(id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL REFERENCES sessions(id)
  ON DELETE CASCADE, run_id TEXT NOT NULL, command TEXT NOT NULL, targets TEXT NOT NULL,
  started TEXT NOT NULL, status TEXT NOT NULL, hosts INTEGER NOT NULL, findings INTEGER NOT NULL,
  synthetic INTEGER NOT NULL, report TEXT NOT NULL);
CREATE INDEX runs_session ON runs(session_id);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE progress(exercise TEXT NOT NULL, question TEXT NOT NULL, solved TEXT, attempts INTEGER
  NOT NULL DEFAULT 0, hinted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(exercise, question));
CREATE TABLE snapshots(name TEXT PRIMARY KEY, created TEXT NOT NULL, fixes TEXT NOT NULL);
"""


def data_directory() -> Path:
    """Platform application-data folder. ``PROBEQUILL_HOME`` overrides it."""
    if override := os.environ.get("PROBEQUILL_HOME"):
        return Path(override)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ProbeQuill"
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "ProbeQuill"
    return (
        Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "probequill"
    )


@dataclass(frozen=True)
class SessionRow:
    id: int
    name: str
    notes: str
    created: str
    runs: int


@dataclass(frozen=True)
class RunRow:
    id: int
    session_id: int
    run_id: str
    command: str
    targets: str
    started: str
    status: str
    hosts: int
    findings: int
    synthetic: bool


@dataclass(frozen=True)
class QuestionProgress:
    solved: bool
    attempts: int
    hinted: bool


class Store:
    """Thread-safe wrapper around the database file."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = private_dir(directory or data_directory())
        self.path = self.directory / "probequill.db"
        open_private(self.path, "a").close()  # create with mode 0600 before SQLite opens it
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.execute("PRAGMA foreign_keys=ON")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > DB_VERSION:
            self._db.close()
            raise UsageError("This data was written by a newer version of ProbeQuill")
        if version == 0:
            self._db.executescript(f"BEGIN;{_SCHEMA}PRAGMA user_version={DB_VERSION};COMMIT;")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _run(self, sql: str, *values: Any) -> sqlite3.Cursor:
        with self._lock, self._db:
            return self._db.execute(sql, values)

    def _all(self, sql: str, *values: Any) -> list[tuple[Any, ...]]:
        with self._lock:
            return self._db.execute(sql, values).fetchall()

    # -- investigations ----------------------------------------------------------------------
    def create_session(self, name: str) -> int:
        name = name.strip()[:120]
        if not name:
            raise UsageError("An investigation needs a name")
        row = self._run("INSERT INTO sessions(name, created) VALUES(?,?)", name, timestamp())
        return int(row.lastrowid or 0)

    def sessions(self) -> list[SessionRow]:
        rows = self._all(
            "SELECT s.id, s.name, s.notes, s.created, COUNT(r.id) FROM sessions s LEFT JOIN runs r "
            "ON r.session_id = s.id GROUP BY s.id ORDER BY s.id DESC"
        )
        return [SessionRow(*row) for row in rows]

    def update_session(
        self, session_id: int, *, name: str | None = None, notes: str | None = None
    ) -> None:
        if name is not None and name.strip():
            self._run("UPDATE sessions SET name=? WHERE id=?", name.strip()[:120], session_id)
        if notes is not None:
            self._run("UPDATE sessions SET notes=? WHERE id=?", notes, session_id)

    def delete_session(self, session_id: int) -> None:
        self._run("DELETE FROM sessions WHERE id=?", session_id)

    def save_run(self, session_id: int, report: dict[str, Any]) -> int:
        report = normalize(report)
        row = self._run(
            "INSERT INTO runs(session_id, run_id, command, targets, started, status, hosts, findings, "
            "synthetic, report) VALUES(?,?,?,?,?,?,?,?,?,?)",
            session_id, str(report.get("run_id", "")), str(report.get("command", "")),
            ", ".join(map(str, report.get("targets", [])))[:500], str(report.get("started_at", "")),
            str(report.get("status", "")), len(report.get("hosts", [])), len(report.get("findings", [])),
            int(bool(report.get("synthetic"))), json.dumps(report, default=str),
        )  # fmt: skip
        return int(row.lastrowid or 0)

    def runs(self, session_id: int) -> list[RunRow]:
        rows = self._all(
            "SELECT id, session_id, run_id, command, targets, started, status, hosts, findings, synthetic "
            "FROM runs WHERE session_id=? ORDER BY id DESC",
            session_id,
        )
        return [RunRow(*row) for row in rows]

    def load_run(self, row_id: int) -> dict[str, Any]:
        rows = self._all("SELECT report FROM runs WHERE id=?", row_id)
        if not rows:
            raise ReportError("This run no longer exists")
        return normalize(json.loads(rows[0][0]))

    def delete_run(self, row_id: int) -> None:
        self._run("DELETE FROM runs WHERE id=?", row_id)

    # -- settings ----------------------------------------------------------------------------
    def get(self, key: str, default: Any = None) -> Any:
        rows = self._all("SELECT value FROM settings WHERE key=?", key)
        return json.loads(rows[0][0]) if rows else default

    def put(self, key: str, value: Any) -> None:
        self._run("INSERT OR REPLACE INTO settings VALUES(?,?)", key, json.dumps(value))

    # -- lab ---------------------------------------------------------------------------------
    def record_attempt(self, exercise: str, question: str, correct: bool) -> None:
        self._run(
            "INSERT INTO progress(exercise, question, solved, attempts) VALUES(?,?,?,1) ON CONFLICT DO "
            "UPDATE SET attempts = attempts + (solved IS NULL), solved = COALESCE(solved, excluded.solved)",
            exercise, question, timestamp() if correct else None,
        )  # fmt: skip

    def record_hint(self, exercise: str, question: str) -> None:
        self._run(
            "INSERT INTO progress(exercise, question, hinted) VALUES(?,?,1) ON CONFLICT DO UPDATE SET "
            "hinted = CASE WHEN solved IS NULL THEN 1 ELSE hinted END",
            exercise, question,
        )  # fmt: skip

    def progress(self) -> dict[tuple[str, str], QuestionProgress]:
        rows = self._all("SELECT exercise, question, solved, attempts, hinted FROM progress")
        return {(e, q): QuestionProgress(s is not None, a, bool(h)) for e, q, s, a, h in rows}

    def reset_progress(self, exercise: str | None = None) -> None:
        if exercise is None:
            self._run("DELETE FROM progress")
        else:
            self._run("DELETE FROM progress WHERE exercise=?", exercise)

    def save_snapshot(self, name: str, fixes: set[str]) -> None:
        name = name.strip()[:80]
        if not name:
            raise UsageError("A snapshot needs a name")
        self._run(
            "INSERT OR REPLACE INTO snapshots VALUES(?,?,?)",
            name,
            timestamp(),
            json.dumps(sorted(fixes)),
        )

    def snapshots(self) -> list[tuple[str, str, set[str]]]:
        rows = self._all("SELECT name, created, fixes FROM snapshots ORDER BY created DESC, name")
        return [(name, created, set(json.loads(fixes))) for name, created, fixes in rows]

    def delete_snapshot(self, name: str) -> None:
        self._run("DELETE FROM snapshots WHERE name=?", name)
