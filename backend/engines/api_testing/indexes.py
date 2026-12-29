"""Mongo indexes for the live API testing collections (CLAUDE.md §D: index every query key).

Called once at startup. Each collection is queried by ``repo_id`` first
(ADR-009), so every index leads with it.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

INDEXES: dict[str, list[tuple[list[tuple[str, int]], dict[str, Any]]]] = {
    "coverage_routes": [([("repo_id", 1), ("method", 1), ("template", 1)], {"unique": True})],
    "api_identities": [([("repo_id", 1), ("id", 1)], {"unique": True})],
    "api_code_routes": [([("repo_id", 1), ("method", 1), ("template", 1)], {})],
    "api_spec_routes": [([("repo_id", 1), ("method", 1), ("template", 1)], {})],
    "api_harvested_routes": [([("repo_id", 1), ("template", 1)], {})],
    "api_observed_routes": [([("repo_id", 1), ("method", 1), ("template", 1)], {})],
    "api_imported_routes": [([("repo_id", 1), ("method", 1), ("template", 1)], {"unique": True})],
    # The code stores matrices in "access_matrices"; this file used to index a collection nothing writes.
    "access_matrices": [([("repo_id", 1), ("scan_id", 1)], {}), ([("repo_id", 1), ("baseline", 1)], {})],
    "access_policies": [([("repo_id", 1), ("number", 1)], {"unique": True})],
    "access_policy_drafts": [([("repo_id", 1)], {"unique": True})],
    # created_at is a real date: the retention index removes nothing whose field is text.
    "pentest_requests": [
        ([("scan_id", 1), ("seq", 1)], {"unique": True}),
        ([("created_at", 1)], {"expireAfterSeconds": 30 * 24 * 3600}),
    ],
    "test_reports": [([("scan_id", 1), ("version", 1)], {"unique": True}), ([("repo_id", 1), ("id", 1)], {})],
    "access_results": [([("repo_id", 1), ("scan_id", 1), ("kind", 1)], {})],
    "api_canaries": [([("scan_id", 1)], {})],
    "api_request_shapes": [
        ([("repo_id", 1), ("source", 1), ("method", 1), ("template", 1)], {"unique": True})
    ],
    "api_request_overrides": [([("repo_id", 1), ("method", 1), ("route_key", 1)], {"unique": True})],
    "api_request_attempts": [
        ([("repo_id", 1), ("scan_id", 1), ("template", 1), ("method", 1)], {"unique": True}),
        ([("at", 1)], {"expireAfterSeconds": 90 * 24 * 3600}),
    ],
}


async def ensure_api_testing_indexes(db: Any) -> None:
    for collection, specs in INDEXES.items():
        for keys, options in specs:
            try:
                await db[collection].create_index(keys, **options)
            except Exception as exc:  # noqa: BLE001 — a missing index must not stop startup
                logger.error("index creation failed for %s %s: %s", collection, keys, exc)
