"""Findings that a comment in the code would have hidden.

Every wrapper marks them the same way, ``inline_suppressed`` and
``inline_suppression``; whether the comment is honoured is decided later.
"""

from __future__ import annotations

import os
import re
import shutil
from collections import Counter
from collections.abc import Callable, Hashable, Iterable, Iterator
from pathlib import Path
from typing import Any

PATTERNS: dict[str, re.Pattern[str]] = {
    "semgrep": re.compile(r"(?:#|//|/\*|<!--|--|;)\s*nosem(?:grep)?\b.*"),
    "bandit": re.compile(r"#\s*nosec\b.*"),
    # Opengrep also obeys its own spelling of Semgrep's comment.
    "opengrep": re.compile(r"(?:#|//|/\*|<!--|--|;)\s*(?:nosem(?:grep)?|noopengrep)\b.*"),
    "gitleaks": re.compile(r"(?:(?:#|//|/\*|<!--|--|;)\s*)?gitleaks:allow\b"),
    "trufflehog": re.compile(r"(?:(?:#|//|/\*|<!--|--|;)\s*)?trufflehog:ignore\b"),
    "eslint": re.compile(r"(?://|/\*)\s*eslint(?:-disable(?:-next-line|-line)?)?(?![\w-])(?:.*?\*/|.*$)"),
    "gosec": re.compile(r"(?://|/\*)\s*#nosec\b.*"),
    "hadolint": re.compile(r"#\s*hadolint\s+(?:global\s+)?ignore\s*=.*", re.IGNORECASE),
    "shellcheck": re.compile(r"#\s*shellcheck\s+.*\bdisable\s*=.*"),
    "flake8": re.compile(r"#\s*(?:flake8\s*:\s*)?noqa\b.*", re.IGNORECASE),
    "pylint": re.compile(r"#\s*pylint\s*:\s*disable.*"),
    "sqlfluff": re.compile(r"(?:--|#|/\*)\s*noqa\b.*", re.IGNORECASE),
}
_MAX_BYTES = 2_000_000
_SKIPPED = frozenset({".git", "node_modules", "bower_components"})


def mark(finding: dict, directive: str) -> dict:
    finding["inline_suppressed"] = True
    finding["inline_suppression"] = directive.strip()[:300]
    return finding


def suppression_fields(finding: dict) -> dict[str, Any]:
    """For the aggregator, which builds a new record from a tool's raw one."""
    return {k: finding[k] for k in ("inline_suppressed", "inline_suppression") if k in finding}


def lines_of(path: str | Path) -> list[str]:
    path = Path(path)
    try:
        if path.is_symlink() or path.stat().st_size > _MAX_BYTES:
            return []
        return path.read_text(encoding="utf-8", errors="replace").split("\n")
    except OSError:
        return []


def on_lines(path: str | Path, start: int, end: int, tool: str) -> str | None:
    """The directive written on one of the lines ``start``..``end``."""
    for line in lines_of(path)[max(start - 1, 0) : max(end, start)]:
        if found := PATTERNS[tool].search(line):
            return found.group(0)
    return None


def nearest_above(path: str | Path, line: int, tool: str) -> str:
    """The directive that applies to ``line``: on it, above it, else anywhere in the file."""
    lines = lines_of(path)
    for text in [*reversed(lines[: max(line, 0)]), *lines[max(line, 0) :]]:
        if found := PATTERNS[tool].search(text):
            return found.group(0)
    return f"a {tool} directive in this file"


def files_with(root: str, tool: str, wanted: Callable[[str], bool]) -> Iterator[Path]:
    """Regular files named as ``wanted`` that contain the tool's directive."""
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIPPED)
        for name in sorted(files):
            path = Path(folder, name)
            if wanted(name) and any(PATTERNS[tool].search(line) for line in lines_of(path)):
                yield path


def mark_hidden(
    every: list[dict],
    visible: Iterable[dict],
    key: Callable[[dict], Hashable],
    directive: Callable[[dict], str],
) -> list[dict]:
    """``every`` is the run with comments switched off, ``visible`` the run that obeyed them."""
    left = Counter(key(f) for f in visible)
    for finding in every:
        if left[key(finding)] > 0:
            left[key(finding)] -= 1
        else:
            mark(finding, directive(finding))
    return every


def copy_without_directives(root: str, files: Iterable[Path], tool: str, target: str) -> None:
    """For a tool with no switch: the same files, with the directive broken."""
    for path in files:
        copy = Path(target) / path.relative_to(root)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, copy)
        text = copy.read_bytes().decode("utf-8", "surrogateescape")
        # Not a prefix of the name either: ShellCheck rejects "# shellcheck_off" as a bad directive.
        broken = PATTERNS[tool].sub(lambda m: m.group(0).replace(tool, f"{tool[0]}_{tool[1:]}"), text)
        copy.write_bytes(broken.encode("utf-8", "surrogateescape"))
