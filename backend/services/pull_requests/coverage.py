"""Changed files a scanner would pass over without saying so.

Each is recorded as a failed check, so the scan ends incomplete and the gate
does not pass what nobody has read.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scanners.read_locations import GITHUB_WORKFLOWS

from .changes import Changes, is_code_file

_LARGE_BYTES = 1_000_000  # Semgrep and the workflow check skip larger files without a word


def _changed(checkout: str, changes: Changes) -> list[tuple[str, Path]]:
    files = ((name, Path(checkout) / name) for name in sorted(changes.files))
    return [(name, path) for name, path in files if not path.is_symlink() and path.is_file()]


def large_files(checkout: str, changes: Changes) -> list[str]:
    return [name for name, path in _changed(checkout, changes) if path.stat().st_size >= _LARGE_BYTES]


def record_unchecked(checkout: str, changes: Changes, large: list[str], report: Any) -> None:
    workflows = [name for name in large if name.startswith(f"{GITHUB_WORKFLOWS}/")]
    if workflows:
        why = f"{', '.join(workflows[:5])} is over 1 MB and was not checked"
        report.record_scanner_result("ci_workflow_scanner", success=False, error_message=why)
    # Semgrep stops reading JavaScript at a NUL byte and reports no error.
    cut = [n for n, p in _changed(checkout, changes) if is_code_file(n) and b"\0" in p.read_bytes()]
    unread = (
        [f"{', '.join(cut[:5])} holds a NUL byte, so scanners may have read only part of it"] if cut else []
    )
    # Semgrep can leave a path that starts with whitespace out of its file list, and reports no error.
    odd = [repr(name) for name, _path in _changed(checkout, changes) if name[:1].isspace()]
    if odd:
        unread.append(f"{', '.join(odd[:5])} starts with whitespace, so scanners may have skipped it")
    if unread:
        report.record_scanner_result("changed_files", success=False, error_message="; ".join(unread))
