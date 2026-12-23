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

from scanners.problems import start_collecting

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


async def run_scanner_with_tracking(
    scanner_name: str,
    scanner_func: Callable[[], Awaitable[Any]],
    execution_report: Any,
    enabled: bool = True,
    available: bool = True,
    timeout_seconds: int = 300,
    skip_reason: str | None = None,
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
    if not available:
        execution_report.record_scanner_result(
            scanner_name, success=False, error_message="Scanner not available/installed"
        )
        logger.warning("%s: scanner not available", scanner_name)
        return []
    loop = asyncio.get_running_loop()
    started = loop.time()

    def elapsed_ms() -> int:
        return int((loop.time() - started) * 1000)

    problems = start_collecting()
    try:
        results = await asyncio.wait_for(scanner_func(), timeout=timeout_seconds)
    except TimeoutError:
        message = f"Timed out after {timeout_seconds}s"
        execution_report.record_scanner_result(
            scanner_name, success=False, error_message=message, duration_ms=elapsed_ms()
        )
        logger.error("%s: %s", scanner_name, message)
        return []
    except Exception as exc:  # noqa: BLE001 - recorded as a failed scanner, never fails the scan
        execution_report.record_scanner_result(
            scanner_name, success=False, error_message=str(exc), duration_ms=elapsed_ms()
        )
        logger.error("%s failed: %s", scanner_name, exc)
        return []
    results = _as_list(scanner_name, results)
    if problems:
        # Something was not checked. Keep what was found, but never call it a clean run.
        execution_report.record_scanner_result(
            scanner_name,
            success=False,
            error_message="; ".join(dict.fromkeys(problems))[:1000],
            findings_count=len(results),
            duration_ms=elapsed_ms(),
        )
        logger.error("%s: incomplete, %d findings kept", scanner_name, len(results))
        return results
    execution_report.record_scanner_result(
        scanner_name, success=True, findings_count=len(results), duration_ms=elapsed_ms()
    )
    logger.info("%s completed: %d findings", scanner_name, len(results))
    return results


def _as_list(scanner_name: str, results: Any) -> list:
    if results is None:
        return []
    if isinstance(results, list):
        return results
    logger.warning("%s: expected list, got %s; converting", scanner_name, type(results).__name__)
    return [results] if results else []
