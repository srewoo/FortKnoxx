"""API catalogue and gap classes (PRD F2 minimal; task 2.5).

Merges four sources per repository (ADR-009):

* ``api_code_routes``      — routes extracted from source (task 2.4), refreshed on each SAST scan.
* ``api_spec_routes``      — operations in the repo's OpenAPI/Swagger document.
* ``api_harvested_routes`` — templates scraped from live JS bundles during DAST.
* ``coverage_routes``      — what scans actually sent (task 2.3).

Gap classes (an endpoint can carry several):

* ``orphan``       — in code or spec, never tested.
* ``undocumented`` — in code (or seen live), not in the spec. Only reported when a spec exists.
* ``untested``     — tested before, but not within ``untested_days``.

Shadow and Zombie need production traffic and are deliberately absent (ADR-011).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from services.coverage_ledger import ROUTE_COLLECTION

CODE, SPEC, HARVESTED = "api_code_routes", "api_spec_routes", "api_harvested_routes"
IMPORTED = "api_imported_routes"  # HAR / Postman / listen-proxy captures (task 4.9)
_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
_PARAM = re.compile(r"\{[^}]+\}")


def normalise(template: str) -> str:
    """Compare routes across sources: every parameter is ``{id}``, no trailing slash."""
    return _PARAM.sub("{id}", template.rstrip("/") or "/")


def spec_operations(doc: dict[str, Any]) -> list[tuple[str, str]]:
    """``(METHOD, template)`` for every operation of an OpenAPI 3 / Swagger 2 document."""
    base = str(doc.get("basePath") or "").rstrip("/")
    ops = []
    for path, item in (doc.get("paths") or {}).items():
        for method in (item or {}) if isinstance(item, dict) else {}:
            if method.lower() in _HTTP_METHODS:
                ops.append((method.upper(), f"{base}{path}"))
    return ops


def load_spec_file(path: str | None) -> list[tuple[str, str]]:
    if not path:
        return []
    try:
        return spec_operations(yaml.safe_load(Path(path).read_text()) or {})
    except (OSError, yaml.YAMLError, AttributeError):
        return []


async def _replace(db: Any, collection: str, repo_id: str, docs: list[dict[str, Any]]) -> None:
    await db[collection].delete_many({"repo_id": repo_id})
    if docs:
        await db[collection].insert_many([{**d, "repo_id": repo_id} for d in docs])


async def refresh_code_routes(db: Any, repo_id: str, repo_path: str) -> dict[str, int]:
    """Re-extract source routes and spec operations from a fresh checkout."""
    from engines.api_testing.routes import extract_routes
    from scanners.schemathesis_scanner import _autodetect_spec

    routes = extract_routes(repo_path)
    await _replace(db, CODE, repo_id, [
        {"method": r.method, "template": r.template, "file": r.file, "line": r.line,
         "framework": r.framework, "guards": list(r.guards)} for r in routes])
    spec = load_spec_file(_autodetect_spec(repo_path))
    await _replace(db, SPEC, repo_id, [{"method": m, "template": t} for m, t in spec])
    return {"code_routes": len(routes), "spec_routes": len(spec)}


async def record_harvested(db: Any, repo_id: str, templates: list[str]) -> None:
    await _replace(db, HARVESTED, repo_id, [{"method": "GET", "template": t} for t in sorted(set(templates))])


async def known_routes(db: Any, repo_id: str) -> list[tuple[str, str]]:
    """Every (method, template) known for a repo, across code, spec and harvested sources."""
    out = []
    for coll in (CODE, SPEC, HARVESTED, IMPORTED):
        out += [(d["method"], d["template"]) for d in await db[coll].find({"repo_id": repo_id}, {"_id": 0})
                .to_list(10_000)]
    return out


async def build_catalog(db: Any, repo_id: str, *, untested_days: int = 30,
                        now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    sources: dict[tuple[str, str], dict[str, Any]] = {}
    for coll, label in ((CODE, "code"), (SPEC, "spec"), (HARVESTED, "harvested"), (IMPORTED, "imported")):
        for doc in await db[coll].find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000):
            key = (doc["method"], normalise(doc["template"]))
            entry = sources.setdefault(key, {"method": key[0], "template": doc["template"], "sources": set()})
            entry["sources"].add(label)
            if label == "code":
                entry.update(file=doc.get("file"), line=doc.get("line"), guards=doc.get("guards", []))
    tested = await db[ROUTE_COLLECTION].find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000)
    has_spec = any("spec" in e["sources"] for e in sources.values())
    cutoff = now - timedelta(days=untested_days)
    entries = []
    for (method, template), entry in sorted(sources.items()):
        hits = [r for r in tested if normalise(r["template"]) == template and method in ("ANY", r["method"])]
        last = max((r.get("last_tested") or "" for r in hits), default="")
        gaps = []
        if not hits and entry["sources"] & {"code", "spec", "imported"}:
            gaps.append("orphan")
        if has_spec and "spec" not in entry["sources"]:
            gaps.append("undocumented")
        if hits and last and datetime.fromisoformat(last) < cutoff:
            gaps.append("untested")
        entries.append({**entry, "sources": sorted(entry["sources"]), "last_tested": last or None, "gaps": gaps})
    counts = {g: sum(g in e["gaps"] for e in entries) for g in ("orphan", "undocumented", "untested")}
    return {"repo_id": repo_id, "endpoints": entries, "counts": counts, "total": len(entries),
            "untested_days": untested_days}
