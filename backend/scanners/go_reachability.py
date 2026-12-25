"""Which known-vulnerable Go functions does this repository really call? (govulncheck)

govulncheck type-checks whole packages, so a directory holding several ``main``
files (``go build src/worker_main.go``) breaks it. Each such file is analysed on
its own, with the others hidden through a build overlay; nothing is modified.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from utils import scanner_proc

logger = logging.getLogger(__name__)

_TIMEOUT_S = 240
_TOTAL_TIMEOUT_S = 900  # one repository can hold many modules, each with many programs
_MAX_MODULES = 5
_MAX_MAINS = 12
_SKIP_DIRS = frozenset({"vendor", "testdata", "node_modules", ".git"})
_MAIN_FUNC = re.compile(r"^func main\(\)", re.M)
_IGNORE_TAG = re.compile(r"^//(go:build| \+build) ignore\b", re.M)  # scripts, never built
_DEPS = "{{with .Module}}{{.Path}}{{end}}"
_IGNORED = "{{range .IgnoredGoFiles}}{{$.Dir}}/{{.}}\n{{end}}"
_MAIN_PACKAGE = re.compile(r"^package main\b", re.M)


@dataclass
class GoReachability:
    """``complete`` is False if any part could not be analysed: then "not called" proves nothing."""

    called: set[tuple[str, str]] = field(default_factory=set)  # (advisory id, module)
    known: set[tuple[str, str]] = field(default_factory=set)
    aliases: dict[str, str] = field(default_factory=dict)  # any id -> GO- id
    modules: set[str] = field(default_factory=set)  # modules compiled into the build
    complete: bool = True
    error: str | None = None


def is_available() -> bool:
    return bool(shutil.which("govulncheck") and shutil.which("go"))


def _messages(stdout: str) -> Iterator[dict[str, Any]]:
    decoder, index = json.JSONDecoder(), 0
    while index < len(stdout):
        if stdout[index].isspace():
            index += 1
            continue
        message, index = decoder.raw_decode(stdout, index)
        yield message


def _collect(result: GoReachability, stdout: str) -> None:
    for message in _messages(stdout):
        if osv := message.get("osv"):
            for alias in (osv["id"], *osv.get("aliases", [])):
                result.aliases[alias] = osv["id"]
        if finding := message.get("finding"):
            frame = (finding.get("trace") or [{}])[0]
            key = (finding["osv"], str(frame.get("module") or ""))
            result.known.add(key)
            if frame.get("function"):
                result.called.add(key)


def _module_dirs(repo_path: str) -> list[Path]:
    found = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        if "go.mod" in files:
            found.append(Path(root))
    return found


def _split_mains(module: Path) -> list[list[Path]]:
    """Groups of ``main`` files that share a directory and so can't be built together."""
    by_dir: dict[Path, list[Path]] = {}
    for root, dirs, files in os.walk(module):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in files:
            path = Path(root) / name
            if not name.endswith(".go") or name.endswith("_test.go"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if _MAIN_PACKAGE.search(text) and _MAIN_FUNC.search(text):
                by_dir.setdefault(path.parent, []).append(path)
    return [sorted(files) for files in by_dir.values() if len(files) > 1]


def _overlays(module: Path) -> list[dict[str, str]]:
    """One ``{hidden file: ""}`` map per run, so that every ``main`` file is seen once."""
    groups = _split_mains(module)
    runs = max((len(g) for g in groups), default=1)
    return [
        {
            str(path.resolve()): ""
            for group in groups
            for n, path in enumerate(group)
            if n != min(run, len(group) - 1)
        }
        for run in range(runs)
    ]


def _hidden_by_build_tags(stdout: str) -> bool:
    """True if some source file isn't part of this build (another OS or build tag)."""
    for name in stdout.split("\n"):
        if not name or name.endswith("_test.go"):
            continue
        try:
            if not _IGNORE_TAG.search(Path(name).read_text(encoding="utf-8", errors="replace")):
                return True
        except OSError:
            return True
    return False


def _run(cmd: list[str], module: Path, overlay: str) -> subprocess.CompletedProcess[str]:
    env = {
        "GOFLAGS": f"{os.environ.get('GOFLAGS', '')} -overlay={overlay}".strip(),
        "GOTOOLCHAIN": "local",
        "CGO_ENABLED": "0",  # no C compiler on the repository's #cgo lines
        "GIT_TERMINAL_PROMPT": "0",
    }
    return scanner_proc.run(
        cmd, cwd=str(module), extra_env=env, capture_output=True, text=True, timeout=_TIMEOUT_S,
        needs_network=True, checkout=str(module), repo_writable=True, readable=[overlay],
    )  # fmt: skip


def _analyse_module(module: Path, result: GoReachability) -> None:
    overlays = _overlays(module)
    if len(overlays) > _MAX_MAINS:
        result.complete = False
    for hidden in overlays[:_MAX_MAINS]:
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump({"Replace": hidden}, handle)
            handle.flush()
            scan = _run(["govulncheck", "-json", "./..."], module, handle.name)
            deps = _run(["go", "list", "-deps", "-f", _DEPS, "./..."], module, handle.name)
            ignored = _run(["go", "list", "-f", _IGNORED, "./..."], module, handle.name)
        if scan.returncode or deps.returncode or ignored.returncode:
            result.complete = False
            result.error = (scan.stderr or deps.stderr).strip()[:300]
            continue
        if _hidden_by_build_tags(ignored.stdout):
            result.complete, result.error = False, "some files are only built for another OS or build tag"
        _collect(result, scan.stdout)
        result.modules.update(deps.stdout.split())


def _analyse(repo_path: str) -> GoReachability | None:
    modules = _module_dirs(repo_path)
    if not modules:
        return None
    result = GoReachability(complete=len(modules) <= _MAX_MODULES)
    deadline = time.monotonic() + _TOTAL_TIMEOUT_S
    for module in modules[:_MAX_MODULES]:
        if time.monotonic() > deadline:
            result.complete, result.error = False, "the analysis took too long"
            break
        try:
            _analyse_module(module, result)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            result.complete, result.error = False, str(exc)[:300]
    return result


async def analyse(repo_path: str) -> GoReachability | None:
    """None if this is not a Go repository or govulncheck isn't installed."""
    if not is_available():
        return None
    return await asyncio.to_thread(_analyse, repo_path)
