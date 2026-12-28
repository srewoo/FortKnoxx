"""Is a vulnerable dependency used by the scanned code? One step, one record per language.

Go asks govulncheck whether the vulnerable function is called. Python and
JavaScript look for imports (ADR-033), which can add evidence and can never
remove or demote a finding.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

logger = logging.getLogger(__name__)
IMPORT_TIMEOUT_S = 120


async def _go(vulns: list[dict], repo_path: str) -> dict[str, Any]:
    from engines.triage.advisories import is_dependency
    from engines.triage.reachability import apply_go_reachability
    from scanners import go_reachability

    if not any(is_dependency(v) and str(v.get("file_path")).endswith(("go.mod", "go.sum")) for v in vulns):
        return {}
    result = await go_reachability.analyse(repo_path)
    counts = apply_go_reachability(vulns, result)
    status = "unavailable" if result is None else "complete" if result.complete else "partial"
    if result is not None and result.error:
        logger.warning("Go reachability is incomplete: %s", result.error)
    logger.info("Go reachability (%s): %s", status, counts)
    return {"go": {"status": status, **counts}}


async def _imports(vulns: list[dict], repo_path: str) -> dict[str, Any]:
    """Rollback for this part alone: FORTKNOXX_IMPORT_REACHABILITY=0."""
    if os.environ.get("FORTKNOXX_IMPORT_REACHABILITY", "1") == "0":
        return {}
    from engines.triage.reach import apply_import_reachability
    from engines.triage.reach.manifests import ecosystem

    wanted = [v for v in vulns if ecosystem(v)]
    if not wanted:
        return {}
    # The analysis works on copies: a thread that outlives the time limit must not write to the findings later.
    copies = [dict(v) for v in wanted]
    try:
        stats = await asyncio.wait_for(
            asyncio.to_thread(apply_import_reachability, copies, repo_path), timeout=IMPORT_TIMEOUT_S
        )
    except Exception as exc:  # noqa: BLE001 - the findings stand without this answer
        logger.warning("Import reachability did not finish: %s", type(exc).__name__)
        reason = "timed out" if isinstance(exc, TimeoutError) else type(exc).__name__
        return {"imports": {"status": "failed", "reason": reason}}
    for finding, copy in zip(wanted, copies, strict=True):
        for key in ("reachability", "reachable"):
            if key in copy:
                finding[key] = copy[key]
    logger.info("Import reachability: %s", stats)
    return stats


async def reachability(vulns: list[dict], repo_path: str) -> dict[str, Any]:
    """Rollback for the whole step: FORTKNOXX_REACHABILITY=0."""
    if os.environ.get("FORTKNOXX_REACHABILITY", "1") == "0":
        return {}
    return {**await _go(vulns, repo_path), **await _imports(vulns, repo_path)}
