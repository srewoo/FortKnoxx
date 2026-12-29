"""A pull request must not be able to hide its own findings.

Two ways exist: files that tell a scanner what to leave out, and comments in the
code such as ``nosemgrep``. While a pull request is scanned, its changes to the
files are undone and the comments it adds have no effect. What the target branch
already contains still counts.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from engines.triage.inline_suppression import ADDED_NOTE
from services.scan_pipeline.repo_clone import CloneError

from .changes import Changes, is_config_name, is_scan_config
from .repo_config import OWNED_DIR, is_owned

_MUTE = re.compile(
    r"nosem(?:grep)?|noopengrep|nosec|noqa|gitleaks:allow|trufflehog:ignore|checkov:skip|bridgecrew:skip|tfsec:ignore"
    r"|trivy:ignore|njsscan-ignore|eslint-disable|eslint\s+[\w@/-]+\s*:\s*[\"']?(?:off|0)\b"
    # Any ESLint settings comment can switch a rule off: quoted, as an array, or among other rules.
    r"|(?P<block>/\*\s*)eslint(?=\s|$)|(?P<start>^\s*)eslint(?=\s*$|\s+[\"'{]*[\w@][\w@/-]*[\"']?\s*:)"
    # Checkov's other spellings: its alias, Kubernetes annotations and template metadata.
    r"|cortex:skip|(?:checkov|bridgecrew)\.io/skip|(?P<key>^\s*[\"']?)(?:checkov|bridgecrew)(?=[\"']?\s*:)"
    r"|gosec:disable"
    r"|shellcheck\s+disable|hadolint\s+ignore|hadolint\s+global|pylint:\s*disable|kics-scan|nolint|NOSONAR"
    r"|pragma:\s*allowlist|codeql\[|lgtm\[|brakeman:ignore|horusec:ignore|zizmor:\s*ignore"
    # gosec skips a file that says a tool wrote it.
    r"|Code generated .* DO NOT EDIT",
    re.IGNORECASE | re.MULTILINE,
)


def _is_inside(root: Path, target: Path) -> bool:
    """False if a folder on the way is a link, which could lead out of the checkout."""
    return target.parent.resolve() == (root.resolve() / target.parent.relative_to(root))


def _write(root: Path, name: str, content: str | None) -> bool:
    """Put a settings file back as it was; False where that would delete other content.

    What stands in the way is then part of the pull request and has to be scanned.
    """
    target = root / name
    for parent in reversed(target.relative_to(root).parents[:-1]):
        if (root / parent).is_symlink():
            (root / parent).unlink()  # never write through a link the pull request made
        elif (root / parent).is_file():
            return False
    if target.is_dir() and not target.is_symlink():
        return False
    target.unlink(missing_ok=True)
    if content is not None:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return True


def _refuse_folders(root: Path) -> None:
    """A folder where Semgrep or FortKnoxx expects a file can't be scanned or set aside.

    Semgrep reads no files at all next to a folder named ``.semgrepignore``, and
    removing the folder would let its code pass unseen.
    """
    for folder, folders, _files in os.walk(root):
        folders[:] = [name for name in folders if name != ".git"]
        for name in folders:
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            if not path.is_symlink() and (name.casefold() == ".semgrepignore" or is_owned(relative)):
                raise CloneError(
                    f"'{relative}' is a folder where a settings file belongs, so the code can't be "
                    "checked. Rename the folder."
                )


def _remove_owned(root: Path) -> None:
    """The pull request's settings files, and a linked folder that could stand in for them."""
    for entry in [e for e in root.iterdir() if e.name.casefold() == OWNED_DIR]:
        if entry.is_symlink():
            entry.unlink()
        elif entry.is_dir():
            for child in [c for c in entry.iterdir() if is_owned(f"{OWNED_DIR}/{c.name}")]:
                child.unlink()


def scan_every_folder(checkout: str) -> None:
    """Semgrep skips tests/, vendor/ and more unless the project lists its own exceptions.

    An empty list, where the target branch has none, stops a pull request from
    hiding code by the folder it puts it in.
    """
    own = Path(checkout) / ".semgrepignore"
    if own.is_symlink() or not own.is_file():
        own.unlink(missing_ok=True)
        own.write_text("", encoding="utf-8")


def _linked_settings(root: Path) -> list[Path]:
    found = []
    for folder, folders, files in os.walk(root):
        folders[:] = [name for name in folders if name != ".git"]
        found += [Path(folder) / n for n in (*folders, *files) if is_config_name(n)]
    return [path for path in found if path.is_symlink()]


def restore_scan_config(checkout: str, changes: Changes) -> list[str]:
    """Undo the pull request's changes to scanner settings; returns their names.

    Raises CloneError where the pull request makes its code impossible to scan.
    """
    root = Path(checkout)
    _refuse_folders(root)
    _remove_owned(root)
    restored = [(name, content) for name, content in changes.scan_config.items() if not is_owned(name)]
    # Removals first: on a case-insensitive disk, a new spelling and the old one are the same file.
    restored.sort(key=lambda item: item[1] is not None)
    for name, content in [*changes.owned_config.items(), *restored]:
        if not _write(root, name, content) and content is not None:
            changes.config_notes.append(f"{name} of the target branch could not be put back")
    # A link that was there before still leads to a file the pull request can edit.
    for path in _linked_settings(root):
        path.unlink()
        changes.config_notes.append(f"{path.relative_to(root).as_posix()} is a link; it was ignored")
    return sorted(changes.scan_config)


def _silence(match: re.Match[str]) -> str:
    kept = match["block"] or match["start"] or match["key"] or ""
    return kept + "_" + match[0][len(kept) + 1 :]


def _without_mutes(line: str) -> str:
    """Keeps the length, so columns still fit."""
    return _MUTE.sub(_silence, line)


def _neuter(path: Path, numbers: set[int] | None) -> set[int]:
    """Rewrite those lines (None: all); returns the ones that had a muting comment."""
    # Bytes, and only \n as line end: like git, which counted the lines.
    lines = path.read_bytes().split(b"\n")
    changed = set()
    for number in range(1, len(lines) + 1) if numbers is None else numbers:
        if number > len(lines):
            continue
        text = lines[number - 1].decode("utf-8", "surrogateescape")
        silenced = _without_mutes(text)
        if silenced != text:
            lines[number - 1] = silenced.encode("utf-8", "surrogateescape")
            changed.add(number)
    if changed:
        path.write_bytes(b"\n".join(lines))
    return changed


def ignore_new_mutes(checkout: str, changes: Changes) -> list[str]:
    """Switch off the muting comments the pull request adds; returns the files that have some."""
    root, changed = Path(checkout), []
    for name in sorted(changes.files):
        path = root / name
        # Where no line can be called old, every muting comment counts as added.
        is_all_new = name in changes.unreadable or name in changes.switched_on
        if is_scan_config(name) or not (is_all_new or _MUTE.search(changes.added_text.get(name, ""))):
            continue
        if path.is_symlink() or not path.is_file() or not _is_inside(root, path):
            continue
        numbers = _neuter(path, None if is_all_new else changes.added_lines.get(name, set()))
        if numbers:
            changes.muted_lines[name] = numbers
            changed.append(name)
    return changed


def _family(directive: str) -> str:
    """``nosemgrep`` and ``nosem``, or any spacing, are the same kind of comment."""
    words = re.sub(r"\s+", " ", directive.casefold()).lstrip("/* \"'")
    return words.replace("nosemgrep", "nosem")


def comment_added(changes: Changes) -> Callable[[dict[str, Any]], bool]:
    """Could the comment that mutes this finding be one the pull request adds?

    The finding names the comment, not its line. So any added comment of the
    same kind in the file counts: when in doubt the finding is shown.
    """

    def added(finding: dict[str, Any]) -> bool:
        path = str(finding.get("file_path"))
        directive = str(finding.get("inline_suppression") or "").strip()
        if path in changes.unreadable or path in changes.switched_on or not directive:
            return True
        text = changes.added_text.get(path, "")
        kinds = {_family(match[0]) for match in _MUTE.finditer(directive)}
        if not kinds:
            return directive in text
        return any(_family(match[0]) in kinds for match in _MUTE.finditer(text))

    return added


def note_new_mutes(findings: list[dict[str, Any]], changes: Changes) -> None:
    """Say on a finding that the comment next to it, added here, does not mute it."""
    for finding in findings:
        muted = changes.muted_lines.get(str(finding.get("file_path")), set())
        start = finding.get("line_start") or 0
        end = max(finding.get("line_end") or start, start)
        if start > 0 and any(start - 1 <= line <= end for line in muted):
            finding["suppression_note"] = ADDED_NOTE
