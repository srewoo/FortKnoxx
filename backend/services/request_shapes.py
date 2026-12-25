"""Storage of request shapes, user overrides and attempt records (ADR-023).

Every query is by ``repo_id``. A shape is stored as a JSON string because
schemas hold keys Mongo refuses (``$ref``, dots). Override values are
encrypted whole; their field names and flags are not.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from engines.api_testing.builder.model import AttemptRecord, OperationShape, Override, Source
from engines.api_testing.builder.openapi import repository_shapes
from engines.api_testing.builder.seeds import seed_shapes
from engines.api_testing.builder.traffic import merge_shape
from engines.api_testing.credential_store import CredentialCipher, CredentialStoreUnavailable
from services.api_catalog import normalise

logger = logging.getLogger(__name__)
SHAPES, OVERRIDES, ATTEMPTS = "api_request_shapes", "api_request_overrides", "api_request_attempts"
_MAX_DOCS = 5000


def _document(repo_id: str, shape: OperationShape, now: datetime) -> dict[str, Any]:
    return {
        "repo_id": repo_id,
        "method": shape.method,
        "template": shape.template,
        "source": shape.source.value,
        "shape_json": shape.model_dump_json(),
        "updated_at": now.isoformat(),
    }


def _parsed(text: str) -> OperationShape | None:
    try:
        return OperationShape.model_validate_json(text)
    except ValidationError as exc:
        logger.warning("a stored request shape was not used: %d errors", exc.error_count())
        return None


async def save_shapes(db: Any, repo_id: str, source: Source, shapes: list[OperationShape]) -> None:
    """Replaces what this source said about the repository before."""
    await db[SHAPES].delete_many({"repo_id": repo_id, "source": source.value})
    if shapes:
        now = datetime.now(UTC)
        await db[SHAPES].insert_many([_document(repo_id, s, now) for s in shapes[:_MAX_DOCS]])


async def merge_traffic(db: Any, repo_id: str, shapes: list[OperationShape]) -> int:
    """Traffic adds up across imports instead of replacing."""
    scope = {"repo_id": repo_id, "source": Source.TRAFFIC.value}
    docs = await db[SHAPES].find(scope, {"_id": 0}).to_list(_MAX_DOCS)
    stored = {(d["method"], d["template"]): d["shape_json"] for d in docs}
    for shape in shapes:
        key = scope | {"method": shape.method, "template": shape.template}
        text = stored.get((shape.method, shape.template))
        old = _parsed(text) if text else None
        merged = merge_shape(old, shape) if old else shape
        stored[(shape.method, shape.template)] = merged.model_dump_json()
        await db[SHAPES].update_one(key, {"$set": _document(repo_id, merged, datetime.now(UTC))}, upsert=True)
    return len(shapes)


async def delete_request_data(db: Any, repo_id: str) -> None:
    """Everything the builder stored about a repository, for when the repository is deleted."""
    for collection in (SHAPES, OVERRIDES, ATTEMPTS):
        await db[collection].delete_many({"repo_id": repo_id})


async def load_shapes(db: Any, repo_id: str) -> list[OperationShape]:
    docs = await db[SHAPES].find({"repo_id": repo_id}, {"_id": 0}).to_list(_MAX_DOCS * 3)
    return [shape for d in docs if (shape := _parsed(d.get("shape_json", ""))) is not None]


async def refresh_code_shapes(db: Any, repo_id: str, repo_path: str) -> dict[str, int]:
    """Called with a fresh checkout of the main branch: descriptions and handler source."""
    described = await asyncio.to_thread(repository_shapes, repo_path)
    seeded = await asyncio.to_thread(seed_shapes, repo_path)
    await save_shapes(db, repo_id, Source.SPEC, described)
    await save_shapes(db, repo_id, Source.SEED, seeded)
    return {"spec_shapes": len(described), "seed_shapes": len(seeded)}


async def save_override(
    db: Any, repo_id: str, override: Override, user_id: str, cipher: CredentialCipher | None
) -> None:
    """Raises ``CredentialStoreUnavailable`` when there are values and no key to seal them with."""
    blob = None
    if override.body is not None or override.params:
        if cipher is None:
            raise CredentialStoreUnavailable("override values cannot be stored without an encryption key")
        blob = cipher.encrypt(json.dumps({"body": override.body, "params": override.params}))
    key = {"repo_id": repo_id, "method": override.method, "route_key": normalise(override.template)}
    document = override.model_dump(exclude={"body", "params"}) | {
        "blob": blob,
        "body_fields": sorted(override.body or {}),
        "param_fields": sorted(override.params),
        "updated_by": user_id,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    await db[OVERRIDES].update_one(key, {"$set": {**key, **document}}, upsert=True)


async def override_views(db: Any, repo_id: str) -> list[dict[str, Any]]:
    """Flags and field names; never values."""
    hidden = {"_id": 0, "blob": 0, "route_key": 0, "repo_id": 0, "tenant_id": 0}
    docs = await db[OVERRIDES].find({"repo_id": repo_id}, {"_id": 0}).to_list(_MAX_DOCS)
    return [{k: v for k, v in d.items() if k not in hidden} for d in docs]


def _override(document: dict[str, Any], cipher: CredentialCipher | None) -> Override:
    fields = {k: document.get(k) for k in ("method", "template")}
    flags = {k: bool(document.get(k)) for k in ("excluded", "allow_side_effect", "allow_unremovable")}
    if not document.get("blob"):
        return Override.model_validate(fields | flags)
    try:
        if cipher is None:
            raise CredentialStoreUnavailable("no encryption key")
        values = json.loads(cipher.decrypt(document["blob"]))
    except Exception as exc:  # noqa: BLE001 - whatever the cipher raises, the values are unknown
        logger.error("override values could not be read (%s); the route's permissions are ignored",
                     type(exc).__name__)  # fmt: skip
        # An exclusion still holds. A permission given for the user's own values does not.
        return Override.model_validate(fields | {"excluded": flags["excluded"]})
    return Override.model_validate(fields | flags | values)


async def load_overrides(
    db: Any, repo_id: str, cipher: CredentialCipher | None
) -> dict[tuple[str, str], Override]:
    """Keyed by ``(method, normalised template)``."""
    docs = await db[OVERRIDES].find({"repo_id": repo_id}, {"_id": 0}).to_list(_MAX_DOCS)
    return {(d["method"], d["route_key"]): _override(d, cipher) for d in docs}


async def record_attempts(db: Any, repo_id: str, scan_id: str, records: Iterable[AttemptRecord]) -> None:
    """One row per operation of a scan; once built, a later failure does not erase that."""
    latest: dict[tuple[str, str], AttemptRecord] = {}
    for record in records:
        key = (record.method, record.template)
        if record.status_kind == "built" or latest.get(key, record).status_kind != "built":
            latest[key] = record
    for (method, template), record in latest.items():
        row = {"repo_id": repo_id, "scan_id": scan_id, "method": method, "template": template}
        stored = await db[ATTEMPTS].find_one(row, {"_id": 0})
        if stored and stored["status_kind"] == "built" and record.status_kind != "built":
            continue
        document = record.model_dump(mode="json") | {"at": datetime.now(UTC)}
        await db[ATTEMPTS].update_one(row, {"$set": {**row, **document}}, upsert=True)


def _row(document: dict[str, Any]) -> dict[str, Any]:
    names = ("method", "template", "reason", "http_status", "message", "fields", "source", "attempts")
    return {"status": document["status_kind"]} | {n: document.get(n) for n in names}


async def list_attempts(
    db: Any, repo_id: str, scan_id: str, *, cursor: str | None = None, limit: int = 100
) -> tuple[list[dict[str, Any]], str | None, dict[str, int]]:
    """``(rows by template then method, next cursor, totals of the whole scan)``."""
    scope = {"repo_id": repo_id, "scan_id": scan_id}
    query: dict[str, Any] = dict(scope)
    if cursor:
        template, _, method = cursor.rpartition(" ")
        query["$or"] = [{"template": {"$gt": template}}, {"template": template, "method": {"$gt": method}}]
    limit = max(1, min(limit, 200))
    order = [("template", 1), ("method", 1)]
    docs = await db[ATTEMPTS].find(query, {"_id": 0}).sort(order).limit(limit + 1).to_list(limit + 1)
    rows = [_row(d) for d in docs[:limit]]
    after = f"{rows[-1]['template']} {rows[-1]['method']}" if len(docs) > limit else None
    totals = {
        kind: await db[ATTEMPTS].count_documents({**scope, "status_kind": kind})
        for kind in ("built", "not_run")
    }
    return rows, after, totals
