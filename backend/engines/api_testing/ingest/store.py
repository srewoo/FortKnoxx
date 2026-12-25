"""Persistence of imported route templates (task 4.9).

Stored: ``{repo_id, method, template, source, count, last_seen}``, the names of
auth headers seen, and the field names and types of accepted write requests
(ADR-023). Body values, URLs and header values stay in memory and are
discarded after the import.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from engines.api_testing.ingest.model import ImportedExchange

logger = logging.getLogger(__name__)
COLLECTION = "api_imported_routes"
SOURCES = {"har", "postman", "newman", "proxy"}


async def import_routes(db: Any, repo_id: str, exchanges: list[ImportedExchange], source: str) -> dict[str, Any]:
    if source not in SOURCES:
        raise ValueError(f"unknown import source {source!r}")
    grouped: Counter[tuple[str, str]] = Counter((e.method, e.template) for e in exchanges)
    auth: dict[tuple[str, str], set[str]] = {}
    for e in exchanges:
        auth.setdefault((e.method, e.template), set()).update(e.auth_header_names)
    now = datetime.now(UTC).isoformat()
    for (method, template), count in grouped.items():
        fields: dict[str, Any] = {"source": source, "last_seen": now}
        if auth[(method, template)]:
            fields["auth_headers"] = sorted(auth[(method, template)])
        await db[COLLECTION].update_one(
            {"repo_id": repo_id, "method": method, "template": template},
            {"$set": fields, "$inc": {"count": count}}, upsert=True)
    schemes = sorted({n for names in auth.values() for n in names})
    result = {"exchanges": len(exchanges), "routes": len(grouped), "auth_headers": schemes}
    return result | await _store_shapes(db, repo_id, exchanges)


async def _store_shapes(db: Any, repo_id: str, exchanges: list[ImportedExchange]) -> dict[str, Any]:
    # The routes are already stored: a failure here must not look like a failed import, nor like success.
    # Imported here: the builder reads this package's exchange model.
    from engines.api_testing.builder.traffic import traffic_shapes
    from services import request_shapes

    try:
        count = await request_shapes.merge_traffic(db, repo_id, traffic_shapes(exchanges))
    except Exception:  # noqa: BLE001
        logger.exception("request shapes of an import were not stored", extra={"repo_id": repo_id})
        return {"request_shapes": None, "request_shapes_error": "Request shapes were not stored."}
    return {"request_shapes": count}


async def imported_templates(db: Any, repo_id: str) -> list[tuple[str, str]]:
    docs = await db[COLLECTION].find({"repo_id": repo_id}, {"_id": 0}).to_list(None)
    return sorted({(d["method"], d["template"]) for d in docs})
