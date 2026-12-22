"""Scanner adapters for the benchmark harness.

Every adapter returns predictions ``{file, line, scanner, cwe, rule_id}``;
the runner maps ``file`` to a ground-truth case id via the dataset spec.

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

logger = logging.getLogger("benchmark.scanners")

Adapter = Callable[[Path], list[dict]]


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


def scan_semgrep(target: Path) -> list[dict]:
    binary = _semgrep_bin()
    if not binary:
        logger.warning("semgrep not found — skipped")
        return []
    # Datasets live under a gitignored dir; Semgrep honours .gitignore, which
    # silently produced ZERO results on Juliet. Benchmarks must scan everything.
    results, errors = run_semgrep(binary, str(target), timeout=3600, extra_args=("--no-git-ignore",))
    if errors:
        logger.info("semgrep reported %d non-fatal error(s)", len(errors))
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


def _run_json(cmd: list[str], cwd: Path | None = None, timeout: int = 1800) -> dict:
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        logger.warning("%s failed: %s", cmd[0], exc)
        return {}
    try:
        return json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        logger.warning("%s emitted non-JSON (rc=%s): %s", cmd[0], proc.returncode, proc.stderr[:300])
        return {}


def scan_bandit(target: Path) -> list[dict]:
    binary = _find_bin(("bandit",), (_BACKEND / "venv" / "bin",))
    if not binary:
        return []
    data = _run_json([binary, "-r", "-f", "json", "-q", str(target)])
    return [
        {
            "file": r.get("filename"),
            "line": r.get("line_number"),
            "scanner": "bandit",
            "cwe": normalise_cwe((r.get("issue_cwe") or {}).get("id")),
            "rule_id": r.get("test_id"),
        }
        for r in data.get("results", [])
    ]


def scan_gosec(target: Path) -> list[dict]:
    binary = _find_bin(("gosec",), (_BACKEND / ".tools" / "bin",))
    if not binary or not any(target.rglob("*.go")):
        return []
    data = _run_json([binary, "-fmt=json", "./..."], cwd=target)
    return [
        {
            "file": r.get("file"),
            # gosec reports multi-line issues as "12-14".
            "line": int(str(r.get("line") or 0).split("-")[0]),
            "end_line": int(str(r.get("line") or 0).split("-")[-1]),
            "scanner": "gosec",
            "cwe": normalise_cwe((r.get("cwe") or {}).get("id")),
            "rule_id": r.get("rule_id"),
        }
        for r in data.get("Issues", [])
    ]


SCANNERS: dict[str, Adapter] = {
    "semgrep": scan_semgrep,
    "bandit": scan_bandit,
    "gosec": scan_gosec,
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
