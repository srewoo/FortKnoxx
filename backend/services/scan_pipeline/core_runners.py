"""Built-in runners for Semgrep, Gitleaks, Trivy and Checkov.

Each raises on a crash or a missing binary instead of returning ``[]`` so the
execution report can tell a broken scanner from a clean result.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

from scanners.gitleaks_allow import mark_allowed
from utils import scanner_proc

from .checkov_runner import run_checkov

logger = logging.getLogger(__name__)

_BACKEND_ROOT = Path(__file__).resolve().parents[2]


def semgrep_candidates() -> list[str]:
    """Every Semgrep that is on this machine, the preferred one first."""
    venv_bin = os.path.dirname(sys.executable)
    tool_bin = _BACKEND_ROOT / ".tools" / "semgrep" / "bin"
    candidates = [
        os.environ.get("FORTKNOXX_SEMGREP_BIN"),
        str(tool_bin / "pysemgrep"),
        os.path.join(venv_bin, "pysemgrep"),
        os.path.join(venv_bin, "semgrep"),
        shutil.which("pysemgrep"),
        shutil.which("semgrep"),
    ]
    return [path for path in candidates if path and os.path.exists(path)]


def _runs(path: str) -> bool:
    try:
        with scanner_proc.outside_scan():  # cached for the process: no scan's stop may decide it
            probe = scanner_proc.run(
                [path, "--version"], capture_output=True, text=True, timeout=30, needs_network=False
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Semgrep at %s failed to run (%s), trying next", path, exc)
        return False
    if probe.returncode != 0:
        logger.warning("Semgrep at %s is not runnable (rc=%s), trying next", path, probe.returncode)
    return probe.returncode == 0


@functools.lru_cache(maxsize=1)
def _runnable_semgrep() -> str:
    """Raises instead of returning None: lru_cache must not remember a failed lookup."""
    for path in semgrep_candidates():
        if _runs(path):
            logger.info("Semgrep resolved to %s", path)
            return path
    raise LookupError("no runnable Semgrep")


def resolve_semgrep() -> str | None:
    """Resolve a Semgrep binary that actually RUNS.

    WHY: trusting PATH order lets a broken global install (e.g. a host Python
    with an incompatible ``opentelemetry``) shadow the working one and
    silently kill every SAST scan. Semgrep lives in its own venv (Docker:
    /opt/semgrep; local: backend/.tools/semgrep) because current releases pin
    dependencies that conflict with the app. Each candidate is verified with
    ``--version`` (rc 0) and the first runnable one wins.
    """
    try:
        return _runnable_semgrep()
    except LookupError:
        return None


resolve_semgrep.cache_clear = _runnable_semgrep.cache_clear  # type: ignore[attr-defined]


def _only(name: str) -> str:
    """An ``--include`` pattern for exactly this file of the checkout."""
    escaped = "".join(f"[{c}]" if c in "*?[{}" else "\\\\" if c == "\\" else c for c in name)
    return f"--include=/{escaped}"


async def run_semgrep_scan(repo_path: str, large_files: tuple[str, ...] | None = None) -> list[dict]:
    """``large_files``: checkout paths to read although they are over Semgrep's size limit.

    None in a repository scan, where a source file over the limit is a gap to report. A pull
    request scan names the large files it changed; a large file it did not touch is not its gap.
    """
    semgrep_bin = resolve_semgrep()
    if not semgrep_bin:
        raise RuntimeError("Semgrep not available")
    # Shared with the benchmark harness so published metrics describe exactly this rule set.
    from engines.sast_config import run_semgrep

    results, _errors = await asyncio.to_thread(
        run_semgrep, semgrep_bin, repo_path, oversized_is_a_gap=large_files is None
    )
    if large_files:
        # A run of its own: lifting the limit for the whole checkout would also read the bundles
        # nobody changed, and giving up on one of those fails the scan.
        args = ("--max-target-bytes=0", *map(_only, large_files))
        more, _errors = await asyncio.to_thread(run_semgrep, semgrep_bin, repo_path, extra_args=args)
        found = {_place(r) for r in results}
        results += [r for r in more if _place(r) not in found]
    return results


def _place(result: dict) -> tuple:
    return (result.get("check_id"), result.get("path"), str(result.get("start")), str(result.get("end")))


def _gitleaks(repo_path: str) -> list[dict]:
    # Not into the checkout: a report committed there would be read back as ours.
    with tempfile.TemporaryDirectory(prefix="fkx-gitleaks-") as work:
        return _gitleaks_into(repo_path, os.path.join(work, "report.json"))


def _gitleaks_into(repo_path: str, output_file: str) -> list[dict]:
    cmd = [
        "gitleaks",
        "detect",
        "--source",
        repo_path,
        "--report-path",
        output_file,
        "--report-format",
        "json",
        "--no-git",
        "--ignore-gitleaks-allow",  # reported and marked below, not obeyed
    ]
    result = scanner_proc.run(
        cmd, capture_output=True, text=True, timeout=300, needs_network=False,
        checkout=repo_path, writable=[os.path.dirname(output_file)],
    )  # fmt: skip
    # Exit 1 means "leaks found". It always writes a report, also when it is empty.
    if result.returncode not in (0, 1) or not os.path.exists(output_file):
        raise RuntimeError(f"Gitleaks exited {result.returncode} without a report: {result.stderr[-300:]}")
    with open(output_file) as fh:
        data = json.load(fh)
    return mark_allowed(data, repo_path) if isinstance(data, list) else []


async def run_gitleaks_scan(repo_path: str) -> list[dict]:
    if not shutil.which("gitleaks"):
        raise RuntimeError("Gitleaks not available")
    return await asyncio.to_thread(_gitleaks, repo_path)


def _trivy(repo_path: str) -> list[dict]:
    # Started in the checkout for its .trivyignore; --config keeps a trivy.yaml there from being read.
    cmd = ["trivy", "fs", "--format", "json", "--quiet", "--config", os.devnull, repo_path]
    result = scanner_proc.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=600,
        needs_network=True,
        checkout=repo_path,
        cwd=repo_path,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Trivy exited {result.returncode}: {result.stderr[:300]}")
    if not result.stdout.strip():
        raise RuntimeError(f"Trivy wrote no report: {result.stderr[-300:]}")
    data = json.loads(result.stdout)
    vulns: list[dict] = []
    for item in data.get("Results", []) or []:
        vulns.extend({**v, "Target": item.get("Target")} for v in item.get("Vulnerabilities", []) or [])
    return vulns


async def run_trivy_scan(repo_path: str) -> list[dict]:
    if not shutil.which("trivy"):
        raise RuntimeError("Trivy not available")
    return await asyncio.to_thread(_trivy, repo_path)


async def run_checkov_scan(repo_path: str) -> list[dict]:
    if not shutil.which("checkov"):
        raise RuntimeError("Checkov not available")
    return await asyncio.to_thread(run_checkov, repo_path)
