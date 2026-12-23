"""A pull request must not be able to hide its own findings.

Two ways exist: files that tell a scanner what to leave out, and comments in the
code such as ``nosemgrep``. While a pull request is scanned, its changes to the
files are undone and the comments it adds have no effect. What the target branch
already contains still counts.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from .changes import Changes, is_scan_config

_MUTE = re.compile(
    r"nosem(?:grep)?|nosec|noqa|gitleaks:allow|trufflehog:ignore|checkov:skip|tfsec:ignore|trivy:ignore"
    r"|njsscan-ignore|eslint-disable|shellcheck\s+disable|hadolint\s+ignore|hadolint\s+global|pylint:\s*disable"
    r"|kics-scan|nolint|NOSONAR|pragma:\s*allowlist|codeql\[|lgtm\[|brakeman:ignore|horusec:ignore",
    re.IGNORECASE,
)


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _is_inside(root: Path, target: Path) -> bool:
    """False if a folder on the way is a link, which could lead out of the checkout."""
    return target.parent.resolve() == (root.resolve() / target.parent.relative_to(root))


def restore_scan_config(checkout: str, changes: Changes) -> list[str]:
    """Undo the pull request's changes to scanner settings; returns their names."""
    root = Path(checkout)
    for name, content in changes.scan_config.items():
        target = root / name
        for parent in reversed(target.relative_to(root).parents[:-1]):
            if (root / parent).is_symlink() or (root / parent).is_file():
                _remove(root / parent)  # never write through a link the pull request made
        _remove(target)
        if content is not None:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    return sorted(changes.scan_config)


def _without_mutes(line: str) -> str:
    """Keeps the length, so columns still fit."""
    return _MUTE.sub(lambda match: "_" + match[0][1:], line)


def ignore_new_mutes(checkout: str, changes: Changes) -> list[str]:
    """Switch off the muting comments the pull request adds; returns the files that have some."""
    root, changed = Path(checkout), []
    for name in sorted(changes.files):
        path, is_unreadable = root / name, name in changes.unreadable
        if is_scan_config(name) or not (is_unreadable or _MUTE.search(changes.added_text.get(name, ""))):
            continue
        if path.is_symlink() or not path.is_file() or not _is_inside(root, path):
            continue
        # Bytes, and only \n as line end: like git, which counted the lines.
        before = path.read_bytes()
        lines = before.split(b"\n")
        numbers = range(1, len(lines) + 1) if is_unreadable else changes.added_lines.get(name, set())
        for number in numbers:
            if number <= len(lines):
                text = lines[number - 1].decode("utf-8", "surrogateescape")
                lines[number - 1] = _without_mutes(text).encode("utf-8", "surrogateescape")
        after = b"\n".join(lines)
        if after != before:
            path.write_bytes(after)
            changed.append(name)
    return changed
