"""Private file helpers: scan results describe other people's networks, so keep them owner-only."""

from __future__ import annotations

import os
from pathlib import Path
from typing import IO


def private_dir(path: Path) -> Path:
    """Create ``path`` (mode 0700) if missing. An existing directory keeps its permissions."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def open_private(path: Path, mode: str, *, newline: str | None = None) -> IO[str]:
    """Open a text file for ``x``, ``w`` or ``a``, creating it with mode 0600."""
    flags = os.O_WRONLY | os.O_CREAT | {"x": os.O_EXCL, "w": os.O_TRUNC, "a": os.O_APPEND}[mode]
    return os.fdopen(
        os.open(path, flags, 0o600), mode.replace("x", "w"), encoding="utf-8", newline=newline
    )
