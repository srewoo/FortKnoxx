"""Persistence of imported route templates (task 4.9).

Only ``{repo_id, method, template, source, count, last_seen}`` (plus the names
of auth headers seen) is stored; bodies, URLs and header values stay in
memory and are discarded after the import.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from engines.api_testing.ingest.model import ImportedExchange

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
    return {"exchanges": len(exchanges), "routes": len(grouped), "auth_headers": schemes}


async def imported_templates(db: Any, repo_id: str) -> list[tuple[str, str]]:
    docs = await db[COLLECTION].find({"repo_id": repo_id}, {"_id": 0}).to_list(None)
    return sorted({(d["method"], d["template"]) for d in docs})
