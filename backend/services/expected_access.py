"""Expected access in a live scan (ADR-024): load what is declared, store what was observed.

Off (the default): scans judge exactly as before and the summary says verdicts are inferred.
"""

from __future__ import annotations

from typing import Any

from engines.api_testing.expected import leads
from engines.api_testing.expected.apply import Declared
from engines.feature_tiers import experimental_enabled
from services import access_policy_store as store

__all__ = ["BrokenPointer", "finish", "for_scan"]
BrokenPointer = store.BrokenPointer
_MAX_ROWS = 5000


async def for_scan(
    db: Any, repo_id: str, routes: list[tuple[str, str]]
) -> tuple[Declared | None, dict[tuple[str, str], list[str]]]:
    """``(what the runner applies, the guards the code names per route)``; ``(None, {})`` when off.

    Raises ``BrokenPointer`` when the repository names a version that cannot be applied: the
    access tests then fail with that reason instead of running as if nothing were declared.
    """
    if not experimental_enabled(store.FEATURE):
        return None, {}
    found = await store.active_policy(db, repo_id)
    code = await db.api_code_routes.find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000)
    policy, number = found if found else (None, None)
    return Declared(policy, number, routes, leads.select(code)), leads.guards(code)


async def finish(db: Any, repo_id: str, scan_id: str, result: dict[str, Any]) -> dict[str, Any]:
    """Store the judged rows and return the summary part. Rows are kept even with nothing declared,
    because a draft is built from them."""
    judged = result.pop("expected", None)
    if judged is None:
        repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0, store.POINTER: 1}) or {}
        return {
            "basis": "inferred",
            "feature": "off",
            "policy_number": None,
            # Said, so nobody believes a stored declaration was applied.
            "declaration_stored": repo.get(store.POINTER) is not None,
        }
    await store.store_results(db, repo_id, scan_id, judged.rows[:_MAX_ROWS])
    return {
        **judged.summary,
        "feature": "on",
        "rows_stored": min(len(judged.rows), _MAX_ROWS),
        "rows": len(judged.rows),
    }
