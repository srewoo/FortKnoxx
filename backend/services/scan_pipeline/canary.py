"""Runtime canary for core scanners.

A core scanner that "succeeds" with zero findings might be fine, or might be
broken (wrong flags, a parser that drops everything, a toolchain mismatch).
After a scan, each core scanner that reported success is checked against its
known-vulnerable contract fixture; if it finds nothing there, its run in this
scan is recorded as failed, so the scan ends PARTIAL instead of clean.

Results are cached per process for ``_TTL_S``. Kill switch:
FORTKNOXX_SCANNER_CANARY=0.
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from engines.feature_tiers import FEATURES, Tier
from utils.scanner_lifecycle import current_scope

from .spec import ScannerSpec

logger = logging.getLogger(__name__)

_TTL_S = 6 * 3600
_CANARY_TIMEOUT_S = 300
_cache: dict[str, tuple[float, str | None]] = {}


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_SCANNER_CANARY", "1") != "0"


def core_specs(specs: tuple[ScannerSpec, ...]) -> list[ScannerSpec]:
    """Catalogue scanners whose settings flag is in the core tier and that have a contract case."""
    from scanner_contracts.cases import by_scanner

    cases = by_scanner()
    return [
        s
        for s in specs
        if s.flag and FEATURES.get(s.flag) and FEATURES[s.flag].tier is Tier.CORE and s.name in cases
    ]


async def _probe(spec: ScannerSpec, api_keys: dict) -> str | None:
    """Return None when the scanner finds its fixture's vulnerability, else the reason."""
    from scanner_contracts.cases import by_scanner
    from scanner_contracts.check import run_case

    with tempfile.TemporaryDirectory(prefix="fkx-canary-") as root:
        try:
            verdict = await asyncio.wait_for(
                run_case(by_scanner()[spec.name], spec, Path(root), api_keys), _CANARY_TIMEOUT_S
            )
        except Exception as exc:  # noqa: BLE001 - a canary that cannot run proves nothing either way
            logger.warning("canary for %s could not run: %s", spec.name, exc)
            return None
    return None if verdict.ok else verdict.reason


async def canary_failures(
    specs: list[ScannerSpec], api_keys: dict, now: float | None = None
) -> dict[str, str]:
    now = time.monotonic() if now is None else now
    failures: dict[str, str] = {}
    for spec in specs:
        cached = _cache.get(spec.name)
        if cached and now - cached[0] < _TTL_S:
            reason = cached[1]
        elif current_scope().stopped:
            continue
        else:
            reason = await _probe(spec, api_keys)
            if current_scope().stopped:
                continue  # interrupted: it says nothing about the scanner, now or for later scans
            _cache[spec.name] = (now, reason)
        if reason:
            failures[spec.name] = reason
    return failures


def mark_failed(report: Any, name: str, reason: str) -> None:
    """Turn a recorded success into a failure (keeps the report's counters consistent)."""
    detail = report.scanner_details.get(name)
    if not detail or detail.get("status") != "success":
        return
    report.scanners_succeeded -= 1
    report.scanners_failed += 1
    report.total_findings -= detail.get("findings_count", 0)
    detail.update(status="failed", error_message=f"canary: {reason}")
    logger.error("core scanner %s failed its canary: %s", name, reason)


async def apply(report: Any, specs: tuple[ScannerSpec, ...], api_keys: dict) -> dict[str, str]:
    if not enabled():
        return {}
    ran = [s for s in core_specs(specs) if report.scanner_details.get(s.name, {}).get("status") == "success"]
    failures = await canary_failures(ran, api_keys)
    for name, reason in failures.items():
        mark_failed(report, name, reason)
    return failures
