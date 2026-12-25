"""Run the scanner that reported a finding again, on one copy of the file.

The same wrappers as a repository scan, so their isolation applies here too.
Anything that stops a scanner from checking raises :class:`NotChecked`: an empty
list may only mean "looked and found nothing".
"""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from engines.semgrep_policy import MAX_TARGET_BYTES
from scanners import problems
from services.fix_checkov import file_checks, resource_of
from services.fix_scanners import StrictBanditScanner, StrictESLintScanner
from services.scan_aggregator import ScanAggregator
from services.scan_pipeline import core_runners

_TIMEOUT_S = 300


class NotChecked(RuntimeError):
    """The scanner could not look, so nothing is known."""


async def _semgrep(workspace: str, target: str) -> list[dict]:
    from engines.sast_config import run_semgrep

    binary = await asyncio.to_thread(core_runners.resolve_semgrep)
    if not binary:
        raise NotChecked("Semgrep is not installed")
    if (Path(workspace) / target).stat().st_size > MAX_TARGET_BYTES:
        raise NotChecked("The file is larger than Semgrep reads")
    results, errors = await asyncio.to_thread(run_semgrep, binary, workspace)
    if any(str(e.get("path", "")).endswith(target) for e in errors):
        raise NotChecked("Semgrep could not read all of the file")
    return results


async def _class_based(factory: Callable[[], Any], workspace: str) -> list[dict]:
    scanner = factory()
    if not await scanner.is_available():
        raise NotChecked("The scanner is not installed")
    return await scanner.scan(workspace)


async def _checkov(workspace: str, target: str) -> list[dict]:
    if not shutil.which("checkov"):
        raise NotChecked("Checkov is not installed")
    return await asyncio.to_thread(file_checks, workspace, Path(target).name, _TIMEOUT_S)


def _add_checkov(collected: ScanAggregator, checks: list[dict], must_evaluate: str | None) -> None:
    """Keep failed and skipped checks: a skip written into the file fixes nothing."""
    if must_evaluate and must_evaluate not in map(resource_of, checks):
        raise NotChecked(f"Checkov no longer evaluates {must_evaluate}, the resource it reported")
    for check in checks:
        if (check.get("check_result") or {}).get("result") == "PASSED":
            continue
        before = len(collected.vulnerabilities)
        collected.add_checkov([check])
        for finding in collected.vulnerabilities[before:]:
            finding["resource"] = resource_of(check)


Run = Callable[[str, str], Awaitable[list]]
_SCANNERS: dict[str, tuple[Run, str]] = {
    "semgrep": (_semgrep, "add_semgrep"),
    "bandit": (lambda ws, _: _class_based(StrictBanditScanner, ws), "add_bandit"),
    "eslint": (lambda ws, _: _class_based(StrictESLintScanner, ws), "add_eslint"),
    "gitleaks": (lambda ws, _: core_runners.run_gitleaks_scan(ws), "add_gitleaks"),
    "checkov": (_checkov, "add_checkov"),
}


def can_rerun(scanner: str) -> bool:
    return scanner.lower() in _SCANNERS


async def findings_in(scanner: str, workspace: Path, rel: str, *, resource: str | None = None) -> list[dict]:
    """What ``scanner`` reports for ``rel``, in the shape findings are stored in.

    ``resource`` (Checkov) must still be evaluated, or its silence proves nothing.
    """
    if not can_rerun(scanner):
        raise NotChecked(f"FortKnoxx cannot re-run {scanner} to check a fix")
    run, add = _SCANNERS[scanner.lower()]
    found_problems = problems.start_collecting()
    try:
        raw = await asyncio.wait_for(run(str(workspace), rel), _TIMEOUT_S)
    except NotChecked:
        raise
    except Exception as exc:  # noqa: BLE001 - a crashed scanner proves nothing, whatever it raised
        raise NotChecked(f"{scanner} failed: {str(exc)[:300] or type(exc).__name__}") from exc
    if found_problems:
        raise NotChecked(f"{scanner} could not check the file: {found_problems[0]}")
    collected = ScanAggregator(repo_id="verify", scan_id="verify")
    if scanner.lower() == "checkov":
        _add_checkov(collected, raw, resource)
    else:
        getattr(collected, add)(raw)
    name = Path(rel).name
    return [f for f in collected.vulnerabilities if Path(str(f.get("file_path"))).name == name]
