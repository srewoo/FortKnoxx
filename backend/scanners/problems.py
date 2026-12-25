"""How a scanner wrapper says "I could not check this".

An empty list means "checked, nothing found". Anything that stops a tool from
checking must go through ``scan_problem``: the scan then lists the scanner as
failed and still keeps whatever it did find in other files.
"""

from __future__ import annotations

import json
import logging
import subprocess
from contextvars import ContextVar
from typing import Any

logger = logging.getLogger(__name__)

_problems: ContextVar[list[str] | None] = ContextVar("scanner_problems", default=None)
_notes: ContextVar[list[str] | None] = ContextVar("scanner_notes", default=None)


class ScannerNotRun(Exception):
    """The tool could not check this repository at all; the message says why."""


def start_collecting() -> list[str]:
    """Called once per scanner run; returns the list its problems will be added to."""
    found: list[str] = []
    _problems.set(found)
    return found


def start_notes() -> list[str]:
    """Like ``start_collecting``, for what a reader must know about a run that did not fail."""
    found: list[str] = []
    _notes.set(found)
    return found


def scan_note(message: str) -> None:
    logger.warning(message)
    current = _notes.get()
    if current is not None and message not in current:
        current.append(message[:500])


def scan_problem(message: object, *args: object) -> None:
    """Log a failure and attach it to the current scanner run. Takes ``logging`` style arguments."""
    text = str(message) % args if args else str(message)
    logger.error(text)
    current = _problems.get()
    if current is not None:
        current.append(text[:500])


def _text(value: str | bytes | None) -> str:
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value or ""


def output_of(result: subprocess.CompletedProcess, tool: str, ok: tuple[int, ...] = (0,)) -> str:
    """The tool's stdout; reports a problem if it ended with another exit code than ``ok``."""
    if result.returncode not in ok:
        reason = _text(result.stderr).strip() or _text(result.stdout).strip()
        scan_problem(f"{tool} exited {result.returncode}: {reason[-300:]}")
    return _text(result.stdout)


def json_of(result: subprocess.CompletedProcess, tool: str, ok: tuple[int, ...] = (0,)) -> Any | None:
    """The tool's JSON report, or None after reporting why there isn't one."""
    before = _problems.get()
    known = len(before) if before is not None else 0
    text = output_of(result, tool, ok)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        if before is None or len(before) == known:  # the exit code didn't explain it already
            shown = text.strip()[:200] or _text(result.stderr).strip()[-300:]
            scan_problem(f"{tool} wrote no readable report: {shown or 'no output'}")
        return None


def cap(files: list, limit: int, tool: str) -> list:
    """The first ``limit`` files; says so if that leaves some unchecked."""
    if len(files) > limit:
        scan_problem(f"{tool} checked only {limit} of {len(files)} files")
    return files[:limit]
