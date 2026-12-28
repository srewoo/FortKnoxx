"""Storage for the expected-access declaration (ADR-024).

One editable draft per repository; activated versions are immutable and numbered. A scan reads
only the version the repository points at, so there is never a moment with half a declaration.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from engines.api_testing.expected import AccessPolicy, loosens

VERSIONS, DRAFTS, RESULTS = "access_policies", "access_policy_drafts", "access_results"
POINTER = "active_access_policy"
FEATURE = "access_policy"


class StaleDraft(Exception):
    """Someone else saved the draft since it was read."""


class NotAllowed(Exception):
    """The caller may not activate this draft."""


class BrokenPointer(Exception):
    """The repository names a version that is missing or no longer valid."""


def _now() -> str:
    return datetime.now(UTC).isoformat()


async def active(db: Any, repo_id: str) -> dict[str, Any] | None:
    """The stored active version, or None when nothing was ever activated."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0, POINTER: 1}) or {}
    number = repo.get(POINTER)
    if number is None:
        return None
    doc = await db[VERSIONS].find_one({"repo_id": repo_id, "number": number}, {"_id": 0})
    if doc is None:
        raise BrokenPointer(f"expected-access version {number} is named by the repository but is missing")
    return doc


async def active_policy(db: Any, repo_id: str) -> tuple[AccessPolicy, int] | None:
    """What a scan applies. Raises ``BrokenPointer`` instead of falling back to "no declaration"."""
    doc = await active(db, repo_id)
    if doc is None:
        return None
    try:
        return AccessPolicy.model_validate(doc["document"]), int(doc["number"])
    except ValidationError as exc:
        raise BrokenPointer(f"expected-access version {doc['number']} no longer validates") from exc


async def _policy_or_none(db: Any, repo_id: str) -> AccessPolicy | None:
    doc = await active(db, repo_id)
    return AccessPolicy.model_validate(doc["document"]) if doc else None


async def draft(db: Any, repo_id: str) -> dict[str, Any] | None:
    return await db[DRAFTS].find_one({"repo_id": repo_id}, {"_id": 0})


async def view(db: Any, repo_id: str) -> dict[str, Any]:
    problems: list[str] = []
    try:
        current = await active(db, repo_id)
    except BrokenPointer as exc:
        current, problems = None, [str(exc)]
    pending = await draft(db, repo_id)
    out: dict[str, Any] = {"active": current, "draft": pending, "problems": problems, "loosens": []}
    if pending:
        before = AccessPolicy.model_validate(current["document"]) if current else None
        out["loosens"] = loosens(before, AccessPolicy.model_validate(pending["document"]))
    return out


async def save_draft(
    db: Any, repo_id: str, policy: AccessPolicy, *, revision: int, editor: str, source: str = "ui"
) -> dict[str, Any]:
    """Replace the draft. ``revision`` is the one the caller read (0 when there was none)."""
    existing = await draft(db, repo_id)
    if (existing["revision"] if existing else 0) != revision:
        raise StaleDraft("the draft changed since it was opened; reload it")
    editors = sorted({*(existing["editors"] if existing else ()), editor})
    doc = {
        "repo_id": repo_id,
        "revision": revision + 1,
        "document": policy.model_dump(mode="json"),
        "editors": editors,
        "source": source,
        "updated_at": _now(),
    }
    # The filter repeats the revision, so two savers cannot both win.
    query = {"repo_id": repo_id, "revision": revision} if existing else {"repo_id": repo_id}
    result = await db[DRAFTS].update_one(query, {"$set": doc}, upsert=not existing)
    if existing and not getattr(result, "matched_count", 1):
        raise StaleDraft("the draft changed since it was opened; reload it")
    return doc


async def draft_from_scan(
    db: Any, repo_id: str, scan_id: str, editor: str
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Extend the draft (or the active version) with what ``scan_id`` observed. Saved as a draft only."""
    from engines.api_testing.expected.draft import from_scan

    rows = await db[RESULTS].find({"repo_id": repo_id, "scan_id": scan_id}, {"_id": 0}).to_list(20_000)
    if not rows:
        raise LookupError("That scan recorded no access results for this repository")
    pending, current = await draft(db, repo_id), await active(db, repo_id)
    start = (pending or current or {}).get("document")
    code = await db.api_code_routes.find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000)
    document, suggestions = from_scan(rows, start, code)
    await save_draft(
        db, repo_id, AccessPolicy.model_validate(document), revision=pending["revision"] if pending else 0,
        editor=editor, source="scan_draft",
    )  # fmt: skip
    return document, suggestions


async def discard_draft(db: Any, repo_id: str) -> bool:
    result = await db[DRAFTS].delete_one({"repo_id": repo_id})
    return bool(getattr(result, "deleted_count", 0))


async def activate(db: Any, repo_id: str, *, revision: int, approver: str, reason: str) -> dict[str, Any]:
    """Make the draft the active version. A loosening needs someone who did not edit the draft."""
    pending = await draft(db, repo_id)
    if pending is None or pending["revision"] != revision:
        raise StaleDraft("the draft is not the one that was reviewed; reload it")
    policy = AccessPolicy.model_validate(pending["document"])
    looser = loosens(await _policy_or_none(db, repo_id), policy)
    if looser and approver in pending["editors"]:
        raise NotAllowed(
            "This change lets more people in, so it must be approved by someone who did not edit the draft."
        )
    last = (
        await db[VERSIONS].find({"repo_id": repo_id}, {"_id": 0, "number": 1}).sort("number", -1).to_list(1)
    )
    version = {
        "id": f"acp_{uuid.uuid4().hex}",
        "repo_id": repo_id,
        "number": (last[0]["number"] if last else 0) + 1,
        "source": pending.get("source", "ui"),
        "document": pending["document"],
        "editors": pending["editors"],
        "created_at": _now(),
        "approved_by": approver,
        "approved_at": _now(),
        "reason": reason,
        "loosens": looser,
    }
    await db[VERSIONS].insert_one(dict(version))
    await db.repositories.update_one({"id": repo_id}, {"$set": {POINTER: version["number"]}})
    await db[DRAFTS].delete_one({"repo_id": repo_id, "revision": revision})
    return version


async def store_results(db: Any, repo_id: str, scan_id: str, rows: list[dict[str, Any]]) -> None:
    await db[RESULTS].delete_many({"repo_id": repo_id, "scan_id": scan_id})
    if rows:
        await db[RESULTS].insert_many([{**row, "repo_id": repo_id, "scan_id": scan_id} for row in rows])


async def results(
    db: Any, repo_id: str, scan_id: str, *, kind: str | None = None, limit: int = 200, offset: int = 0
) -> dict[str, Any]:
    """Rows of one scan. The scan is always looked up together with its repository."""
    base = {"repo_id": repo_id, "scan_id": scan_id}
    query = {**base, "kind": kind} if kind else base
    total = await db[RESULTS].count_documents(query)
    rows = await db[RESULTS].find(query, {"_id": 0, "tenant_id": 0}).skip(offset).limit(limit).to_list(limit)
    counts: dict[str, int] = {}
    for row in await db[RESULTS].find(base, {"_id": 0, "kind": 1}).to_list(20_000):
        counts[row["kind"]] = counts.get(row["kind"], 0) + 1
    return {"items": rows, "total": total, "offset": offset, "counts": counts}
