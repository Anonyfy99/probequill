"""Exception hierarchy and process exit codes used across ProbeQuill.

Every user-facing failure maps to one exception type, and every exception type maps to one
exit code, so scripts can tell "you gave me bad input" apart from "you are not allowed to scan
that" apart from "the network failed".
"""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Process exit codes. Stable: documented in docs/usage.md."""

    OK = 0
    RUNTIME_ERROR = 1  # network/IO failure that prevented the operation
    USAGE_ERROR = 2  # invalid input, options, or files
    SCOPE_ERROR = 3  # authorization missing or target outside the allowlist
    FINDINGS_THRESHOLD = 4  # --fail-on severity threshold reached
    INTERRUPTED = 130  # Ctrl+C (128 + SIGINT)


class ProbeQuillError(Exception):
    """Base class for expected, explainable failures."""

    exit_code: ExitCode = ExitCode.RUNTIME_ERROR
    hint: str | None = None

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        if hint is not None:
            self.hint = hint


class UsageError(ProbeQuillError, ValueError):
    """Invalid user input (port spec, URL, option combination, file format)."""

    exit_code = ExitCode.USAGE_ERROR


class ScopeError(ProbeQuillError, ValueError):
    """An unauthorized, invalid, or out-of-scope network target was requested.

    Subclasses ValueError for backward compatibility with v0.2 callers.
    """

    exit_code = ExitCode.SCOPE_ERROR


class ResolutionError(ProbeQuillError):
    """A hostname could not be resolved (DNS / network environment problem)."""

    exit_code = ExitCode.RUNTIME_ERROR


class ScanCancelled(ProbeQuillError):
    """The operation was cancelled (Ctrl+C or cancel event)."""

    exit_code = ExitCode.INTERRUPTED


class ReportError(UsageError):
    """A report file is missing, malformed, or uses an unsupported schema."""
