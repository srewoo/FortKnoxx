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
import subprocess
import sys
import tempfile
from pathlib import Path

from utils.scanner_env import scanner_env

logger = logging.getLogger(__name__)

_BACKEND_ROOT = Path(__file__).resolve().parents[2]


@functools.lru_cache(maxsize=1)
def resolve_semgrep() -> str | None:
    """Resolve a Semgrep binary that actually RUNS.

    WHY: trusting PATH order lets a broken global install (e.g. a host Python
    with an incompatible ``opentelemetry``) shadow the working one and
    silently kill every SAST scan. Semgrep lives in its own venv (Docker:
    /opt/semgrep; local: backend/.tools/semgrep) because current releases pin
    dependencies that conflict with the app. Each candidate is verified with
    ``--version`` (rc 0) and the first runnable one wins.
    """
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
    for path in candidates:
        if not path or not os.path.exists(path):
            continue
        try:
            probe = subprocess.run(
                [path, "--version"], capture_output=True, text=True, timeout=30, env=scanner_env()
            )  # noqa: S603
            if probe.returncode == 0:
                logger.info("Semgrep resolved to %s", path)
                return path
            logger.warning("Semgrep at %s is not runnable (rc=%s), trying next", path, probe.returncode)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Semgrep at %s failed to run (%s), trying next", path, exc)
    return None


async def run_semgrep_scan(repo_path: str) -> list[dict]:
    semgrep_bin = resolve_semgrep()
    if not semgrep_bin:
        raise RuntimeError("Semgrep not available")
    # Shared with the benchmark harness so published metrics describe exactly this rule set.
    from engines.sast_config import run_semgrep

    results, _errors = await asyncio.to_thread(run_semgrep, semgrep_bin, repo_path)
    return results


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
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=scanner_env())  # noqa: S603,S607
    # Exit 1 means "leaks found". It always writes a report, also when it is empty.
    if result.returncode not in (0, 1) or not os.path.exists(output_file):
        raise RuntimeError(f"Gitleaks exited {result.returncode} without a report: {result.stderr[-300:]}")
    with open(output_file) as fh:
        data = json.load(fh)
    return data if isinstance(data, list) else []


async def run_gitleaks_scan(repo_path: str) -> list[dict]:
    if not shutil.which("gitleaks"):
        raise RuntimeError("Gitleaks not available")
    return await asyncio.to_thread(_gitleaks, repo_path)


def _trivy(repo_path: str) -> list[dict]:
    cmd = ["trivy", "fs", "--format", "json", "--quiet", repo_path]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=scanner_env())  # noqa: S603,S607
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


def parse_checkov(stdout: str) -> list[dict]:
    """One framework yields a dict; several (terraform + dockerfile) a list."""
    if not stdout.strip():
        raise RuntimeError("Checkov wrote no report")
    data = json.loads(stdout)
    reports = data if isinstance(data, list) else [data]
    failed: list[dict] = []
    for report in reports:
        if isinstance(report, dict):
            failed.extend((report.get("results") or {}).get("failed_checks", []) or [])
    return failed


def _checkov(repo_path: str) -> list[dict]:
    cmd = ["checkov", "-d", repo_path, "-o", "json", "--quiet"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=scanner_env())  # noqa: S603,S607
    # Exit 1 = failed checks found; >1 = Checkov itself broke.
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Checkov exited {result.returncode}: {result.stderr[:300]}")
    return parse_checkov(result.stdout)


async def run_checkov_scan(repo_path: str) -> list[dict]:
    if not shutil.which("checkov"):
        raise RuntimeError("Checkov not available")
    return await asyncio.to_thread(_checkov, repo_path)
