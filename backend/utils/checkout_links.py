"""Remove the links in a checkout that lead out of it, before any tool or parser runs.

A committed link can point at any file of the server: a tool then reads it into
a finding, or a wrapper writes over it.
"""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

logger = logging.getLogger(__name__)

REASON = "links_removed"
_removed: dict[str, int] = {}


def _must_go(path: Path, root: Path) -> bool:
    mode = path.lstat().st_mode
    if not stat.S_ISLNK(mode):
        return not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))  # a pipe, socket or device
    if not Path(os.path.realpath(path)).is_relative_to(root):
        return True
    try:
        target = path.stat().st_mode
    except FileNotFoundError:
        return False  # dangling, but inside: nothing outside can be reached through it
    except OSError:
        return True  # a loop, which tools would follow forever
    return not (stat.S_ISREG(target) or stat.S_ISDIR(target))


def strip_links(checkout: str) -> int:
    """Delete links that leave ``checkout`` and special files; returns how many."""
    root = Path(os.path.realpath(checkout))
    doomed: list[Path] = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        doomed += [p for p in (Path(folder) / n for n in (*dirs, *files)) if _must_go(p, root)]
    for path in doomed:  # decided first: removing one link changes where others resolve
        path.unlink()
    if doomed:
        logger.warning("Removed %d links or special files that led out of the checkout", len(doomed))
    _removed[str(root)] = len(doomed)
    return len(doomed)


def removed_count(checkout: str) -> int:
    return _removed.get(os.path.realpath(checkout), 0)


def forget(checkout: str) -> None:
    _removed.pop(os.path.realpath(checkout), None)


def status_reason(count: int) -> dict[str, str | int]:
    """An entry for a scan's ``status_reasons``. It informs; no scanner failed."""
    detail = f"{count} links or special files that led out of the repository were removed and not scanned."
    return {"scanner": "checkout", "reason": REASON, "count": count, "detail": detail}


def failures(status_reasons: list[dict] | None) -> list[dict]:
    """The reasons that say something was not checked: not a note about the checkout or a setting."""
    return [r for r in status_reasons or [] if r.get("reason") != REASON and r.get("kind") != "config"]
