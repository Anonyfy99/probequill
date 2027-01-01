"""Append-only local audit log (JSON Lines). Never records response bodies or credentials.

Each run writes a ``started`` event (who, what, scope, pinned addresses, options) and exactly one
terminal event: ``completed``, ``interrupted`` or ``failed``.
"""

from __future__ import annotations

import getpass
import json
import platform
from pathlib import Path
from typing import Any

from probequill import __version__
from probequill.fsutil import open_private, private_dir
from probequill.models import timestamp

AUDIT_FILE = "audit.jsonl"


def _operator() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "unknown"


def record(
    output_dir: Path, event: str, target: str, details: dict[str, Any], run_id: str | None = None
) -> Path:
    private_dir(output_dir)
    log_path = output_dir / AUDIT_FILE
    entry = {
        "time": timestamp(),
        "event": event,
        "run_id": run_id,
        "target": target,
        "operator": _operator(),
        "host": platform.node(),
        "tool_version": __version__,
        "details": details,
    }
    with open_private(log_path, "a") as handle:
        handle.write(json.dumps(entry, default=str) + "\n")
    return log_path
