"""Fetch the two commits of an entry from a repository nobody here trusts.

Nothing from the repository may run or reach outside its checkout: no hooks,
no filters or LFS (the user's git config is not read), no submodules, and
symlinks are written as plain files so a scanner cannot be led out of the tree.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .manifest import Entry

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.M)
_TIMEOUT = 900


class FetchError(RuntimeError):
    """The repository or commit could not be obtained."""


@dataclass(frozen=True)
class Trees:
    git_dir: Path
    vulnerable: Path
    fixed: Path
    #: ``(old_start, old_count, new_start, new_count)`` of the entry's file.
    hunks: list[tuple[int, int, int, int]]


def _environment(home: Path) -> dict[str, str]:
    keep = ("PATH", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "TMPDIR")
    return {
        **{name: os.environ[name] for name in keep if name in os.environ},
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }


def git(git_dir: Path, *args: str, index: Path | None = None) -> str:
    env = _environment(git_dir.parent)
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    cmd = [
        "git",
        f"--git-dir={git_dir}",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        *args,
    ]
    try:
        done = subprocess.run(
            cmd, env=env, capture_output=True, text=True, errors="replace", timeout=_TIMEOUT
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FetchError(f"git {args[0]}: {exc}") from exc
    if done.returncode != 0:
        raise FetchError(f"git {args[0]} exited {done.returncode}: {done.stderr.strip()[-300:]}")
    return done.stdout


def _fetch_commit(git_dir: Path, url: str, sha: str, depth: int) -> None:
    try:
        git(git_dir, "cat-file", "-e", f"{sha}^{{commit}}")
    except FetchError:
        git(git_dir, "fetch", "--quiet", f"--depth={depth}", "--no-tags", "--no-recurse-submodules", url, sha)


def _checkout(git_dir: Path, sha: str, tree: Path) -> Path:
    """A plain directory of the commit's files (no ``.git``), made once."""
    done = tree.parent / f"{tree.name}.complete"
    if done.exists() and done.read_text() == sha:
        return tree
    shutil.rmtree(tree, ignore_errors=True)
    tree.mkdir(parents=True)
    index = tree.parent / f"{tree.name}.index"
    index.unlink(missing_ok=True)
    git(git_dir, f"--work-tree={tree}", "checkout", "--quiet", "--force", sha, "--", ".", index=index)
    done.write_text(sha)
    return tree


def _hunks(git_dir: Path, entry: Entry) -> list[tuple[int, int, int, int]]:
    diff = git(
        git_dir, "diff", "-U0", "--no-ext-diff", "--no-textconv", "--no-renames",
        entry.vulnerable_commit, entry.fix_commit, "--", entry.file,
    )  # fmt: skip
    return [(int(a), int(b or 1), int(c), int(d or 1)) for a, b, c, d in _HUNK.findall(diff)]


def fetch_entry(entry: Entry, cache: Path) -> Trees:
    root = (cache / entry.id).resolve()
    git_dir = root / "repo.git"
    if not (git_dir / "HEAD").exists():
        git_dir.mkdir(parents=True, exist_ok=True)
        git(git_dir, "init", "--quiet", "--bare")
    # Depth 2 brings the parent along, which is what verification checks.
    _fetch_commit(git_dir, entry.repository, entry.fix_commit, depth=2)
    _fetch_commit(git_dir, entry.repository, entry.vulnerable_commit, depth=1)
    return Trees(
        git_dir=git_dir,
        vulnerable=_checkout(git_dir, entry.vulnerable_commit, root / "vulnerable"),
        fixed=_checkout(git_dir, entry.fix_commit, root / "fixed"),
        hunks=_hunks(git_dir, entry),
    )
