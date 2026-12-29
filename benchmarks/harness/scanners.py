"""Scanner adapters for the benchmark harness.

Every adapter returns an ``EngineResult`` whose predictions are
``{file, line, scanner, cwe, rule_id}``; the runner maps ``file`` to a
ground-truth case id via the dataset spec. An engine that is missing, errors or
writes unreadable output says so: an empty list only ever means "found nothing".

The runner derives ``fortknoxx`` as the union of these engines (Semgrep runs
the *production* configuration from ``engines.sast_config``) — i.e. what a
FortKnoxx user actually gets.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from engines.sast_config import run_semgrep  # noqa: E402
from engines.triage.cwe_map import normalise_cwe  # noqa: E402
from engines.triage.dataflow.detector import scan_java  # noqa: E402
from engines.triage.dataflow_gate import apply_dataflow_verification  # noqa: E402
from scanners.problems import start_collecting  # noqa: E402
from utils.scanner_env import scanner_env  # noqa: E402

from .cross_file import analyse as analyse_cross_file  # noqa: E402, F401 - for cve_corpus
from .cross_file import scan_cross_file  # noqa: E402
from .engine_result import EngineResult, done, failed, not_run  # noqa: E402

logger = logging.getLogger("benchmark.scanners")

Adapter = Callable[[Path], EngineResult]

# How ``engines.sast_config`` and the Java detector report single files they could
# not check. That is a gap in those files, not a broken run; every other problem is.
_GAVE_UP = ("Semgrep gave up on ", "Java dataflow detector could not check ")


def _find_bin(names: tuple[str, ...], extra_dirs: tuple[Path, ...] = ()) -> str | None:
    for d in extra_dirs:
        for n in names:
            cand = d / n
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    return None


def _semgrep_bin() -> str | None:
    env = os.environ.get("FORTKNOXX_SEMGREP_BIN")
    if env:
        return env
    return _find_bin(("pysemgrep", "semgrep"), (_BACKEND / ".tools" / "semgrep" / "bin",))


def split_problems(problems: list[str]) -> tuple[list[str], list[str]]:
    """``(run-breaking problems, files given up on)``."""
    gave_up = [p for p in problems if p.startswith(_GAVE_UP)]
    return [p for p in problems if p not in gave_up], gave_up


def scan_semgrep(target: Path) -> EngineResult:
    binary = _semgrep_bin()
    if not binary:
        return failed("semgrep", "semgrep is not installed")
    problems = start_collecting()
    processes: list[subprocess.CompletedProcess] = []
    try:
        # Datasets live under a gitignored dir; Semgrep honours .gitignore, which
        # silently produced ZERO results on Juliet. Benchmarks must scan everything.
        results, errors = run_semgrep(
            binary, str(target), timeout=3600, extra_args=("--no-git-ignore",), processes=processes
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return failed("semgrep", f"semgrep did not finish: {exc}")
    fatal, warnings = split_problems(problems)
    if processes and not fatal:
        fatal = _unclean_run(processes[-1], errors)
    if fatal:
        return failed("semgrep", fatal[0])
    warnings += [f"Semgrep warned: {e.get('message')}" for e in errors if not e.get("path")]
    in_files = [str(e["path"]) for e in errors if e.get("path")]
    if in_files:
        warnings.append(f"Semgrep reported {len(in_files)} error(s) in scanned files, e.g. {min(in_files)}")
    return done("semgrep", _semgrep_predictions(results), warnings)


def _unclean_run(proc: subprocess.CompletedProcess, errors: list[dict]) -> list[str]:
    """Why this Semgrep run cannot be scored, although it reported no fatal problem."""
    # A bad exit is acceptable only when every error names the single file it cost us.
    if proc.returncode not in (0, 1) and not (errors and all(e.get("path") for e in errors)):
        said = str(errors[0].get("message") if errors else proc.stderr.strip()[-300:])
        return [f"semgrep exited {proc.returncode}: {said or 'no message'}"]
    try:
        scanned = json.loads(proc.stdout)["paths"]["scanned"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return [f"semgrep did not say which files it scanned (exit {proc.returncode})"]
    return [] if scanned else ["semgrep scanned no files (check ignore files and the target path)"]


def _semgrep_predictions(results: list[dict]) -> list[dict]:
    preds = []
    for r in results:
        meta = (r.get("extra") or {}).get("metadata") or {}
        cwes = meta.get("cwe") or []
        cwes = cwes if isinstance(cwes, list) else [cwes]
        for cwe in cwes or [None]:
            preds.append({
                "file": r.get("path"),
                "line": (r.get("start") or {}).get("line"),
                "end_line": (r.get("end") or {}).get("line"),
                "scanner": "semgrep",
                "cwe": normalise_cwe(cwe),
                "rule_id": r.get("check_id"),
            })
    return preds


class _Unusable(RuntimeError):
    """The tool ran but left nothing that can be scored."""


def _run_json(cmd: list[str], key: str, cwd: Path | None = None, timeout: int = 1800) -> dict:
    """The tool's JSON report. Exit code 1 means "found something" for bandit and gosec."""
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False, env=scanner_env()
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise _Unusable(f"did not finish: {exc}") from exc
    said = (proc.stderr or proc.stdout).strip()[-300:]
    if proc.returncode not in (0, 1):
        raise _Unusable(f"exited {proc.returncode}: {said}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise _Unusable(f"wrote no readable report (exit {proc.returncode}): {said}") from exc
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        raise _Unusable(f"wrote a report without '{key}' (exit {proc.returncode})")
    return data


def scan_bandit(target: Path) -> EngineResult:
    sources = sum(1 for _ in target.rglob("*.py"))
    if not sources:
        return not_run("bandit", "no Python files to check")
    binary = _find_bin(("bandit",), (_BACKEND / "venv" / "bin",))
    if not binary:
        return failed("bandit", "bandit is not installed")
    try:
        data = _run_json([binary, "-r", "-f", "json", "-q", str(target)], "results")
    except _Unusable as exc:
        return failed("bandit", f"bandit {exc}")
    unread = [f"bandit could not check {e.get('filename')}: {e.get('reason')}" for e in data.get("errors") or []]
    if len(unread) >= sources:
        return failed("bandit", f"bandit could not check any file. {unread[0]}")
    if not set(data.get("metrics") or {}) - {"_totals"}:
        return failed("bandit", "bandit checked no files")
    preds = [
        {
            "file": r.get("filename"),
            "line": r.get("line_number"),
            "scanner": "bandit",
            "cwe": normalise_cwe((r.get("issue_cwe") or {}).get("id")),
            "rule_id": r.get("test_id"),
        }
        for r in data["results"]
    ]
    return done("bandit", preds, unread)


def scan_gosec(target: Path) -> EngineResult:
    if not any(target.rglob("*.go")):
        return not_run("gosec", "no Go files to check")
    binary = _find_bin(("gosec",), (_BACKEND / ".tools" / "bin",))
    if not binary:
        return failed("gosec", "gosec is not installed")
    try:
        data = _run_json([binary, "-fmt=json", "./..."], "Issues", cwd=target)
    except _Unusable as exc:
        return failed("gosec", f"gosec {exc}")
    broken = [e.get("error") for errors in (data.get("Golang errors") or {}).values() for e in errors]
    if broken:
        # gosec skips its data-flow analysers on code that does not compile.
        return failed("gosec", f"gosec could not build the Go code: {broken[0]}")
    if not (data.get("Stats") or {}).get("files"):
        return failed("gosec", "gosec checked no files (build constraints may exclude them all)")
    return done("gosec", [_gosec_prediction(r) for r in data["Issues"]])


def _gosec_prediction(r: dict) -> dict:
    # gosec reports multi-line issues as "12-14".
    lines = str(r.get("line") or 0).split("-")
    return {
        "file": r.get("file"),
        "line": int(lines[0]),
        "end_line": int(lines[-1]),
        "scanner": "gosec",
        "cwe": normalise_cwe((r.get("cwe") or {}).get("id")),
        "rule_id": r.get("rule_id"),
    }


SCANNERS: dict[str, Adapter] = {
    "semgrep": scan_semgrep,
    "bandit": scan_bandit,
    "gosec": scan_gosec,
    "cross_file": scan_cross_file,
}


def product_triage(preds: list[dict], target: Path) -> list[dict]:
    """Apply the same deterministic post-scan gate production runs
    (``server.py`` -> ``dataflow_gate``) so ``fortknoxx`` numbers are real."""
    as_findings = [
        {**p, "file_path": p.get("file"), "line_start": p.get("line"), "line_end": p.get("end_line")}
        for p in preds
    ]
    kept, suppressed, counts = apply_dataflow_verification(as_findings, str(target))
    logger.info("product triage: kept %d, suppressed %d (%s)", len(kept), len(suppressed), counts)
    # Interprocedural detector (production runs it on every Java repo too).
    detected = [
        {
            "file": d["file_path"], "line": d["line_start"], "end_line": d["line_end"],
            "scanner": "fortknoxx", "engine": "dataflow", "cwe": d["cwe"], "rule_id": d["category"],
        }
        for d in scan_java(target)
    ]
    logger.info("product triage: dataflow detector added %d finding(s)", len(detected))
    return kept + detected
