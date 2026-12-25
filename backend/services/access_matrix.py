"""Access matrix: who may call what, stored per scan and compared to a baseline (task 3.4).

A cell is (endpoint, role) -> ``allowed`` | ``denied``. Cells come from the
access suite's proofs, so each one is an observed fact, not a judgement:

* ``allowed`` the request as that role returned the protected object;
* ``denied``  the same request was refused.

Tests that could not run leave no cell: "not tested" is never "denied". Nor is a
test nothing could decide (``inconclusive``): it also removes a denial that other
cases of the same cell would have drawn.

A team approves one scan's matrix as the baseline. From then on, *widening*
(denied -> allowed, or a new endpoint open to outsiders) fails the release
gate and names the endpoint, the role and the commit.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

COLLECTION = "access_matrices"
ALLOWED, DENIED = "allowed", "denied"
# Roles that should not normally reach someone else's object or an admin function.
OUTSIDERS = ("anonymous", "other_user")
_OUTCOME = {"confirmed": ALLOWED, "likely": ALLOWED, "not_vulnerable": DENIED}

Cells = dict[str, dict[str, str]]


def build_cells(observations: Iterable[Mapping[str, str]]) -> Cells:
    """Fold ``{endpoint, role, outcome}`` observations; any observed access wins."""
    cells: Cells = {}
    undecided: set[tuple[str, str]] = set()
    for obs in observations:
        if obs["outcome"] == "inconclusive":
            undecided.add((obs["endpoint"], obs["role"]))
        value = _OUTCOME.get(obs["outcome"])
        if value is None:
            continue
        row = cells.setdefault(obs["endpoint"], {})
        if row.get(obs["role"]) != ALLOWED:
            row[obs["role"]] = value
    for endpoint, role in undecided:
        if cells.get(endpoint, {}).get(role) == DENIED:
            del cells[endpoint][role]
    return {endpoint: row for endpoint, row in cells.items() if row}


def diff_cells(baseline: Cells, current: Cells) -> dict[str, list[dict[str, str]]]:
    """Compare only what ``current`` tested, so a PR scan of a few routes is fair."""
    widened, narrowed, unapproved = [], [], []
    for endpoint, row in sorted(current.items()):
        for role, now in sorted(row.items()):
            before = baseline.get(endpoint, {}).get(role)
            change = {"endpoint": endpoint, "role": role, "from": before or "not_in_baseline", "to": now}
            if before == DENIED and now == ALLOWED:
                widened.append(change)
            elif before == ALLOWED and now == DENIED:
                narrowed.append(change)
            elif before is None and now == ALLOWED and role in OUTSIDERS:
                unapproved.append(change)
    return {"widened": widened, "narrowed": narrowed, "new_outsider_access": unapproved}


def is_widening(diff: Mapping[str, list[Any]]) -> bool:
    return bool(diff["widened"] or diff["new_outsider_access"])


async def store_matrix(
    db: Any, *, repo_id: str, scan_id: str, cells: Cells, commit_sha: str | None = None, partial: bool = False
) -> None:
    if not cells:
        return
    await db[COLLECTION].insert_one(
        {
            "id": f"mx_{uuid.uuid4().hex}",
            "kind": "scan",
            "repo_id": repo_id,
            "scan_id": scan_id,
            "commit_sha": commit_sha,
            "partial": partial,  # only the routes a diff touched were tested
            "cells": [{"endpoint": e, "roles": row} for e, row in sorted(cells.items())],
            "created_at": datetime.now(UTC).isoformat(),
        }
    )


def cells_of(doc: Mapping[str, Any] | None) -> Cells:
    # Stored as a list: endpoint templates contain dots, which are not valid Mongo keys.
    return {c["endpoint"]: dict(c["roles"]) for c in (doc or {}).get("cells", [])}


async def matrix_for_scan(db: Any, scan_id: str) -> dict[str, Any] | None:
    return await db[COLLECTION].find_one({"kind": "scan", "scan_id": scan_id}, {"_id": 0})


async def latest_matrix(db: Any, repo_id: str) -> dict[str, Any] | None:
    return await db[COLLECTION].find_one(
        {"kind": "scan", "repo_id": repo_id}, {"_id": 0}, sort=[("created_at", -1)]
    )


async def baseline(db: Any, repo_id: str) -> dict[str, Any] | None:
    return await db[COLLECTION].find_one(
        {"kind": "baseline", "repo_id": repo_id}, {"_id": 0}, sort=[("created_at", -1)]
    )


async def approve_baseline(
    db: Any, *, repo_id: str, scan_id: str, approver: str, reason: str
) -> dict[str, Any]:
    """Approve a scan's matrix. Older baselines stay stored as history.

    A partial (PR) matrix only updates the endpoints it tested.
    """
    matrix = await matrix_for_scan(db, scan_id)
    if matrix is None or matrix["repo_id"] != repo_id:
        raise LookupError("no access matrix for this scan")
    cells = cells_of(matrix)
    if matrix.get("partial"):
        merged = cells_of(await baseline(db, repo_id))
        for endpoint, row in cells.items():
            merged[endpoint] = {**merged.get(endpoint, {}), **row}
        cells = merged
    doc = {
        "id": f"mxb_{uuid.uuid4().hex}",
        "kind": "baseline",
        "repo_id": repo_id,
        "scan_id": scan_id,
        "cells": [{"endpoint": e, "roles": row} for e, row in sorted(cells.items())],
        "approved_by": approver,
        "reason": reason,
        "created_at": datetime.now(UTC).isoformat(),
    }
    await db[COLLECTION].insert_one(dict(doc))
    return doc


async def access_changes(db: Any, scan: Mapping[str, Any]) -> dict[str, Any] | None:
    """Diff of ``scan``'s matrix against the approved baseline; None when either is missing."""
    matrix = await matrix_for_scan(db, str(scan.get("id")))
    approved = await baseline(db, str(scan.get("repo_id")))
    if matrix is None or approved is None:
        return None
    return {
        **diff_cells(cells_of(approved), cells_of(matrix)),
        "commit_sha": matrix.get("commit_sha"),
        "baseline_id": approved["id"],
    }
