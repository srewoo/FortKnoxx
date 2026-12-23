"""What a pull request changes, compared with the commit it branched off from."""

from __future__ import annotations

import logging
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from services.scan_pipeline.repo_clone import CloneError, get_secure_clone_dir, refspec, run_git

logger = logging.getLogger(__name__)

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# Files that tell a scanner what to leave out, or where to get its data from.
_SCAN_CONFIG = frozenset({
    ".semgrepignore", ".gitleaks.toml", ".gitleaksignore", ".trivyignore", ".trivyignore.yaml", "trivy.yaml",
    ".checkov.yaml", ".checkov.yml", ".bandit", ".hadolint.yaml", ".hadolint.yml", ".shellcheckrc", "shellcheckrc",
    ".grype.yaml", ".syft.yaml", "osv-scanner.toml", ".njsscan", ".snyk", ".eslintignore", "kics.config",
    "horusec-config.json", ".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "pip.conf",
})  # fmt: skip


def is_scan_config(path: str) -> bool:
    return path == ".fortknoxx/ignore.yml" or path.rsplit("/", 1)[-1] in _SCAN_CONFIG


@dataclass
class Changes:
    merge_base: str
    files: set[str] = field(default_factory=set)
    added_lines: dict[str, set[int]] = field(default_factory=dict)
    added_text: dict[str, str] = field(default_factory=dict)
    # Lines of the new version that were added, or stand where something was deleted.
    edited_lines: dict[str, set[int]] = field(default_factory=dict)
    created: set[str] = field(default_factory=set)
    # Changed, but git shows no lines: one NUL byte is enough to make a file "binary".
    unreadable: set[str] = field(default_factory=set)
    # Changed scanner settings -> their content before the pull request (None = didn't exist).
    scan_config: dict[str, str | None] = field(default_factory=dict)


def _path(header: str) -> str | None:
    """``b/src/a.py`` from a ``+++`` line; None for /dev/null."""
    name = header[4:].rstrip("\t")
    if name.startswith('"') and name.endswith('"'):  # git quotes tabs, quotes and backslashes
        name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\").replace("\\t", "\t")
    return name[2:] if name[:2] in ("a/", "b/") else None


def parse_diff(diff: str) -> Changes:
    """Read ``git diff -U0``. Counts the lines of a hunk, so content can't pass for a header."""
    out = Changes(merge_base="")
    current: str | None = None
    removed = added = number = 0
    text: dict[str, list[str]] = {}
    for line in diff.split("\n"):
        if added and line.startswith("+"):
            if current:
                out.added_lines[current].add(number)
                text[current].append(line[1:])
            number, added = number + 1, added - 1
        elif removed and line.startswith("-"):
            removed -= 1
        elif match := _HUNK.match(line):
            removed = int(match[1] if match[1] is not None else 1)
            added = int(match[3] if match[3] is not None else 1)
            number = int(match[2])
            if current:  # without added lines, git names the line before the gap
                edited = range(number, number + added) if added else (number, number + 1)
                out.edited_lines.setdefault(current, set()).update(edited)
        elif line.startswith(("--- ", "+++ ")):
            path = _path(line)
            if path:
                out.files.add(path)
            if line.startswith("+++ "):
                current = path
                if path:
                    out.added_lines.setdefault(path, set())
                    text.setdefault(path, [])
    out.added_text = {path: "\n".join(lines) for path, lines in text.items()}
    return out


async def _content_at(commit: str, path: str, cwd: str, url: str, token: str | None) -> str | None:
    listed = ["ls-tree", "--name-only", commit, "--", f":(literal){path}"]
    if not (await run_git(listed, cwd=cwd, url=url, token=token)).strip():
        return None
    return await run_git(["show", f"{commit}:{path}"], cwd=cwd, url=url, token=token)


async def _add_file_list(changes: Changes, cwd: str, url: str, token: str | None) -> None:
    """The complete list, which the diff text is not: it leaves out what git takes for binary."""
    span = [changes.merge_base, "refs/fortknoxx/head"]
    names = ["diff", "--no-ext-diff", "--no-textconv", "--no-renames", "-z"]
    listed = (await run_git([*names, "--name-status", *span], cwd=cwd, url=url, token=token)).split("\0")
    for status, path in zip(listed[::2], listed[1::2], strict=False):
        changes.files.add(path)
        if status == "A":
            changes.created.add(path)
    counted = await run_git([*names, "--numstat", *span], cwd=cwd, url=url, token=token)
    for row in filter(None, counted.split("\0")):
        added, _, path = row.split("\t", 2)
        if added == "-":
            changes.unreadable.add(path)


async def read_changes(url: str, token: str | None, base: str, head: str, name: str) -> Changes:
    """Compare ``head`` with its merge base. Downloads the commit graph, and file contents only as needed."""
    path = get_secure_clone_dir(name)
    if not path:
        raise CloneError("Invalid repository id")
    shutil.rmtree(path, ignore_errors=True)
    Path(path).mkdir(parents=True)
    try:
        await run_git(["init", "-q", "--bare"], cwd=path)
        # git needs a named remote to download missing file contents later on.
        await run_git(["remote", "add", "origin", url], cwd=path)
        for ref, local in ((base, "base"), (head, "head")):
            wanted = f"+{refspec(ref)}:refs/fortknoxx/{local}"
            fetch = ["fetch", "-q", "--no-tags", "--filter=blob:none", "origin", wanted]
            await run_git(fetch, cwd=path, url=url, token=token, ref=ref)
        merge_base = await _merge_base(path)
        diff = await run_git(
            ["-c", "core.quotepath=off", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
             "-U0", merge_base, "refs/fortknoxx/head"],
            cwd=path, url=url, token=token,
        )  # fmt: skip
        changes = parse_diff(diff)
        changes.merge_base = merge_base
        await _add_file_list(changes, path, url, token)
        for config in sorted(filter(is_scan_config, changes.files)):
            changes.scan_config[config] = await _content_at(merge_base, config, path, url, token)
        return changes
    finally:
        shutil.rmtree(path, ignore_errors=True)


async def _merge_base(path: str) -> str:
    try:
        return (await run_git(["merge-base", "refs/fortknoxx/base", "refs/fortknoxx/head"], cwd=path)).strip()
    except CloneError as exc:
        raise CloneError("The pull request shares no history with its target branch") from exc
