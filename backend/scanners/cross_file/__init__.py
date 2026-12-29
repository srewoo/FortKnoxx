"""Cross-file taint analysis with Opengrep (ADR-029). Experimental, off by default.

Follows request data from one file to a dangerous call in another, for Java,
Python and JavaScript/TypeScript, with FortKnoxx's own rules. One engine run per
language, so one that fails does not lose the others. The code is read, never
built or run. Whatever was not analysed is a scan problem, never a clean result.
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from api.schemas.cross_file import CrossFileSummary
from scanners.problems import scan_problem
from utils import scanner_proc

from . import command
from .coverage import LABELS, assess
from .findings import to_findings
from .languages import present, uncovered
from .report import Report, parse

logger = logging.getLogger(__name__)

DEFAULT_BUDGET_S = 900  # shared by the language runs
MAX_GAPS = 20
NO_LANGUAGE = "No Java, Python or JavaScript/TypeScript files to analyse"
_LIMITS = (
    f"Calls more than {command.DEPTH} deep",
    "Lambdas and stream chains, reflection and wiring declared in XML",
    "Data that goes through a database, a queue or another service",
    f"Folders named {', '.join(command.EXCLUDED)}",
)
_JS_AND_TS = "Flows between JavaScript and TypeScript files"


def budget_s() -> int:
    raw = os.environ.get("FORTKNOXX_CROSSFILE_TIMEOUT", "")
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    if raw:
        logger.warning("FORTKNOXX_CROSSFILE_TIMEOUT=%r is not a number of seconds; using the default", raw)
    return DEFAULT_BUDGET_S


def skip_reason(repo_path: str) -> str | None:
    return None if present(Path(repo_path)) else NO_LANGUAGE


@dataclass
class _Analysis:
    root: Path
    summary: CrossFileSummary
    findings: list[dict[str, Any]] = field(default_factory=list)
    unparsed: set[str] = field(default_factory=set)

    def gap(self, message: str) -> None:
        scan_problem(message)
        if len(self.summary.gaps) < MAX_GAPS:
            self.summary.gaps.append(message)

    def add(self, language: str, files: list[str], report: Report) -> None:
        seen = assess(report, language, files)
        for message in seen.gaps:
            self.gap(message)
        self.unparsed |= seen.unparsed_files
        self.summary.languages.append(LABELS[language])
        self.summary.files_not_analysed += seen.files_not_analysed
        self.summary.depth_capped_rules += seen.depth_capped_rules
        self.summary.engine = f"opengrep {report.version}"
        self.findings += to_findings(report, self.root, report.version)


async def _run(root: Path, language: str, timeout: float) -> subprocess.CompletedProcess:
    cmd = command.build(command.binary(), command.rules_file(language))
    try:
        return await asyncio.to_thread(
            scanner_proc.run, cmd, needs_network=False, checkout=str(root), cwd=str(root),
            readable=[str(command.RULES)], capture_output=True, text=True, timeout=timeout,
        )  # fmt: skip
    except FileNotFoundError:
        raise RuntimeError(
            "Cross-file analysis could not start the Opengrep engine. Install it with "
            "backend/docker/install-scanner-binaries.sh or set FORTKNOXX_OPENGREP_BIN."
        ) from None


async def _analyse(analysis: _Analysis, language: str, files: list[str], deadline: float) -> None:
    label = LABELS[language]
    left = deadline - time.monotonic()
    if left <= 0:
        analysis.gap(f"The {label} analysis did not run: the time budget was used up")
        return
    try:
        done = await _run(analysis.root, language, left)
    except subprocess.TimeoutExpired:
        analysis.gap(f"The {label} analysis ran out of its time budget; its findings are lost")
        return
    report = parse(done.stdout)
    if done.returncode not in (0, 1):
        analysis.gap(f"The {label} analysis ended with exit code {done.returncode}")
    if report is None:
        analysis.gap(f"The {label} analysis wrote no readable report")
    elif done.returncode in (0, 1):
        analysis.add(language, files, report)


def _limits(files: list[str]) -> list[str]:
    suffixes = {Path(name).suffix[1:2] for name in files}
    return [*_LIMITS, _JS_AND_TS] if {"j", "t"} <= suffixes else list(_LIMITS)


async def scan(repo_path: str) -> tuple[list[dict[str, Any]], CrossFileSummary]:
    started = time.monotonic()
    root = Path(repo_path).resolve()
    languages = present(root)
    summary = CrossFileSummary(
        engine="opengrep",
        ruleset=command.ruleset_digest(),
        languages_not_covered=uncovered(root),
        depth=command.DEPTH,
        limits=_limits(languages.get("javascript", [])),
    )
    analysis = _Analysis(root, summary)
    deadline = started + budget_s()
    for language, files in sorted(languages.items()):
        await _analyse(analysis, language, files, deadline)
    summary.findings = len(analysis.findings)
    summary.cross_file_findings = sum(1 for f in analysis.findings if f["cross_file"])
    summary.unparsed_files = len(analysis.unparsed)
    summary.depth_capped_rules = sorted(set(summary.depth_capped_rules))
    summary.duration_ms = int((time.monotonic() - started) * 1000)
    return analysis.findings, summary
