"""What Semgrep leaves out, said explicitly, and what comments tried to hide.

Without a ``.semgrepignore`` Semgrep silently skips tests, vendored code and
files over 1 MB. We name our own exclusions instead (test code is demoted by
triage, not left unseen), and count whatever it reports as skipped.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from scanners.inline_suppression import mark, nearest_above
from scanners.problems import scan_note, scan_problem
from utils import scanner_proc

MAX_TARGET_BYTES = 5_000_000
# Version control data, installed dependencies and build output. The trailing slash
# matters: without it Semgrep also drops FILES of these names, a committed .env among them.
EXCLUDED = (
    ".git/", ".hg/", ".svn/", "node_modules/", "bower_components/", "vendor/", ".venv/", "venv/", ".env/",
    ".tox/", "__pycache__/", ".npm/", ".yarn/", "dist/", "build/", "*.min.js", ".semgrep/", ".semgrep_logs/",
)  # fmt: skip
_VCS = frozenset({".git", ".hg", ".svn"})
_WHY = {
    "cli_exclude_flags_match": "version control, dependency or build output",
    "semgrepignore_patterns_match": "listed in .semgrepignore",
    "exceeded_size_limit": f"over the {MAX_TARGET_BYTES // 1_000_000} MB size limit",
}
_SOURCE = frozenset(
    ".py .js .jsx .ts .tsx .mjs .cjs .java .kt .go .rb .php .cs .c .h .cpp .scala .rs .swift .sh .tf .vue".split()
)


def path_args(target: str) -> list[str]:
    """The repository's own root ``.semgrepignore`` replaces our exclusions, as Semgrep does."""
    args = ["--verbose", f"--max-target-bytes={MAX_TARGET_BYTES}"]  # --verbose: lists what was skipped
    if os.path.isfile(os.path.join(target, ".semgrepignore")):
        return args
    args.append("--x-ignore-semgrepignore-files")  # switches Semgrep's built-in list off
    for pattern in EXCLUDED:
        args += ["--exclude", pattern]
    return args


def _files_in(path: str) -> int:
    if _VCS & set(Path(path).parts):
        return 0  # git's own files are not the repository's
    return sum(len(files) for _, _, files in os.walk(path)) if os.path.isdir(path) else 1


def report_skipped(stdout: str, oversized_is_a_gap: bool = True) -> None:
    """``oversized_is_a_gap`` is False where the caller reads the large files it cares about itself."""
    try:
        skipped = json.loads(stdout).get("paths", {}).get("skipped") or []
    except (json.JSONDecodeError, AttributeError):
        return  # parse_semgrep_output reports an unreadable report
    counts: dict[str, int] = {}
    oversized: list[str] = []
    for entry in skipped:
        path, reason = str(entry.get("path")), str(entry.get("reason"))
        counts[reason] = counts.get(reason, 0) + _files_in(path)
        if reason == "exceeded_size_limit" and Path(path).suffix.lower() in _SOURCE:
            oversized.append(path)
    for reason, count in sorted(counts.items()):
        if count:
            scan_note(f"Semgrep skipped {count} files: {_WHY.get(reason, reason)}.")
    if oversized and oversized_is_a_gap:
        scan_problem(
            "Semgrep did not analyse %d source files over the size limit, e.g. %s",
            len(oversized),
            oversized[0],
        )


def _location(rule: str, path: str, line: int) -> tuple[str, str, int]:
    return rule, os.path.normpath(path), line


def _suppressed(sarif: str) -> set[tuple[str, str, int]]:
    found = set()
    for run in json.loads(Path(sarif).read_text()).get("runs") or []:
        for result in run.get("results") or []:
            if result.get("suppressions"):
                place = result["locations"][0]["physicalLocation"]
                found.add(
                    _location(
                        result["ruleId"], place["artifactLocation"]["uri"], place["region"]["startLine"]
                    )
                )
    return found


def mark_nosem(results: Iterable[dict], sarif: str) -> None:
    """Semgrep's SARIF, unlike its JSON, says which results a comment would hide."""
    try:
        hidden = _suppressed(sarif)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        scan_problem(f"Semgrep did not say which findings its comments hide: {exc}")
        return
    for result in results:
        line = result["start"]["line"]
        if _location(result["check_id"], result["path"], line) in hidden:
            mark(result, nearest_above(result["path"], line, "semgrep"))


def run_marked(
    cmd: Sequence[str], target: str, *, writable: Sequence[str] = (), **how: Any
) -> scanner_proc.ScannerResult:
    """``scanner_proc.run`` for Semgrep with ``--json``: our exclusions, comments switched off and marked."""
    with tempfile.TemporaryDirectory(prefix="fkx-semgrep-") as work:
        sarif = os.path.join(os.path.realpath(work), "results.sarif")
        extra = ["--disable-nosem", f"--sarif-output={sarif}", *path_args(target)]
        if any(str(arg).startswith("--max-target-bytes") for arg in cmd):
            # The caller lifts the limit for files it names (a pull request's large changed files).
            extra = [arg for arg in extra if not arg.startswith("--max-target-bytes")]
        proc = scanner_proc.run(
            [*cmd, *extra, target], capture_output=True, text=True, checkout=target,
            writable=[os.path.dirname(sarif), *writable], **how,
        )  # fmt: skip
        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc  # the caller reports it
        if report.get("results"):
            mark_nosem(report["results"], sarif)
            proc.stdout = json.dumps(report)
    return proc
