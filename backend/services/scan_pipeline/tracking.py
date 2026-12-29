"""Shared scan context and the tracked runner every scanner goes through.

WHY: a scanner that crashes, times out or is not installed must show up in
the execution report, so the scan ends PARTIAL instead of looking clean.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from scanners.problems import ScannerNotRun, start_collecting, start_notes
from services.scan_state import NOT_INSTALLED
from utils.scanner_lifecycle import scanner_scope

logger = logging.getLogger(__name__)


@dataclass
class ScanContext:
    repo_id: str
    scan_id: str
    repo_path: str
    settings: Any
    limits: Any
    repo_stats: Any
    report: Any
    api_keys: dict[str, Any] = field(default_factory=dict)
    custom_llm: Any = None  # EndpointConfig when a custom LLM API is saved
    categories: tuple[str, ...] = ()
    cyclonedx: bytes | None = None  # filled in by Syft
    cross_file: dict | None = None  # what the cross-file analysis covered
    # Pull request scans only: was the comment muting a finding added by it, and
    # which file names it chose (those prove nothing about being test code).
    comment_added: Callable[[dict], bool] | None = None
    unproven_paths: frozenset[str] = frozenset()
    # Set by a pull request scan, which reads the large files it changed in a run of their own.
    semgrep_large_files: tuple[str, ...] | None = None
    required: tuple[str, ...] = ()  # what this scan cannot be complete without
    restored: dict[str, Any] = field(default_factory=dict)  # finished by an earlier attempt
    changes: list[dict] = field(default_factory=list)  # a pull request's changed files, one row each
    ended_early: bool = False  # timed out, cancelled or crashed: keep, don't spend


async def run_scanner_with_tracking(
    scanner_name: str,
    scanner_func: Callable[[], Awaitable[Any]],
    execution_report: Any,
    enabled: bool = True,
    available: bool = True,
    timeout_seconds: int = 300,
    skip_reason: str | None = None,
    broken: str | None = None,
) -> list:
    """Run one scanner, record its outcome, and return its findings (``[]`` on any failure)."""
    if not enabled:
        execution_report.record_scanner_result(
            scanner_name, success=True, skipped=True, skip_reason="Disabled in settings"
        )
        return []
    if skip_reason:
        execution_report.record_scanner_result(
            scanner_name, success=True, skipped=True, skip_reason=skip_reason
        )
        logger.info("%s: skipped (%s)", scanner_name, skip_reason)
        return []
    if broken or not available:
        _record_cannot_run(execution_report, scanner_name, broken)
        return []
    run = await _run_stoppable(scanner_func, timeout_seconds)
    if run.not_run:
        _record_not_run(scanner_name, execution_report, run)
        return []
    results = [] if run.error else _as_list(scanner_name, run.results)
    error = run.error
    if not error and run.problems:
        # Something was not checked. Keep what was found, but never call it a clean run.
        error = "; ".join(dict.fromkeys(run.problems))[:1000]
    execution_report.record_scanner_result(
        scanner_name,
        success=not error,
        error_message=error or None,
        findings_count=len(results),
        duration_ms=run.duration_ms,
    )
    _annotate(execution_report, scanner_name, run)
    if error:
        logger.error("%s failed: %s (%d findings kept)", scanner_name, error, len(results))
    else:
        logger.info("%s completed: %d findings", scanner_name, len(results))
    return results


def _record_cannot_run(report: Any, name: str, broken: str | None) -> None:
    """``broken``: the tool is there but cannot work, which is a failure and not an absence."""
    report.record_scanner_result(name, success=False, error_message=broken or NOT_INSTALLED)
    if not broken:
        report.scanner_details[name]["unavailable"] = True
    logger.warning("%s: %s", name, broken or "scanner not available")


@dataclass
class _Run:
    results: Any
    error: str
    problems: list[str]
    duration_ms: int
    isolation: str | None
    notes: list[str]
    not_run: str


def _annotate(execution_report: Any, scanner_name: str, run: _Run) -> None:
    detail = execution_report.scanner_details[scanner_name]
    if run.notes:
        detail["warnings"] = run.notes
    if run.isolation:  # None: the scanner started no process
        detail["isolation"] = run.isolation


def _record_not_run(scanner_name: str, execution_report: Any, run: _Run) -> None:
    execution_report.record_scanner_result(
        scanner_name, success=True, skipped=True, skip_reason=run.not_run, duration_ms=run.duration_ms
    )
    detail = execution_report.scanner_details[scanner_name]
    detail["status"] = "not_run"  # not "skipped": nobody switched it off
    _annotate(execution_report, scanner_name, run)
    logger.warning("%s did not run: %s", scanner_name, run.not_run)


async def _run_stoppable(scanner_func: Callable[[], Awaitable[Any]], timeout_seconds: int) -> _Run:
    """Run one scanner; whatever it started is stopped when it ends, times out or is cancelled."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    problems, notes = start_collecting(), start_notes()
    results, error, not_run = None, "", ""
    async with scanner_scope() as scope:
        try:
            results = await asyncio.wait_for(scanner_func(), timeout=timeout_seconds)
        except TimeoutError:
            error = f"Timed out after {timeout_seconds}s"
        except ScannerNotRun as exc:
            not_run = str(exc)
        except Exception as exc:  # noqa: BLE001 - recorded as a failed scanner, never fails the scan
            error = str(exc) or type(exc).__name__
    duration = int((loop.time() - started) * 1000)
    return _Run(results, error, problems, duration, scope.isolation, notes, not_run)


def _as_list(scanner_name: str, results: Any) -> list:
    if results is None:
        return []
    if isinstance(results, list):
        return results
    logger.warning("%s: expected list, got %s; converting", scanner_name, type(results).__name__)
    return [results] if results else []
