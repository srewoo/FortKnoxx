"""Explicit traffic ingestion routes (task 4.9, ADR-011).

HAR / Postman / Newman uploads and a listen-mode recording proxy for test
environments. Nothing here intercepts production traffic.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, UploadFile, status

from api import deps
from engines.api_testing.ingest.har import IngestFormatError, parse_har
from engines.api_testing.ingest.postman import parse_postman
from engines.api_testing.ingest.proxy import ProxyRefused, RecordingProxy
from engines.api_testing.ingest.store import import_routes
from engines.feature_tiers import require_experimental
from services.production_targets import targets_production

router = APIRouter(tags=["ingest"])
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
_PROXIES: dict[str, RecordingProxy] = {}


async def _repo(db: Any, repo_id: str) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    return repo


def _hosts(repo: dict[str, Any]) -> set[str]:
    target = repo.get("target_url") or repo.get("dast_url") or ""
    host = (urlparse(str(target)).hostname or "").lower()
    if not host:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Repository has no registered target host")
    return {host}


async def _read_json(file: UploadFile) -> Any:
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Upload exceeds 20 MB")
    try:
        return json.loads(data)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Upload is not valid JSON") from exc


@router.post("/repositories/{repo_id}/imports/har")
async def import_har(repo_id: str, file: UploadFile, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await _repo(db, repo_id)
    hosts = _hosts(repo)
    doc = await _read_json(file)
    try:
        exchanges = parse_har(doc, hosts)
    except IngestFormatError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    total = len(doc["log"]["entries"])
    result = await import_routes(db, repo_id, exchanges, "har")
    return {**result, "source": "har", "skipped": total - len(exchanges)}


@router.post("/repositories/{repo_id}/imports/postman")
async def import_postman(repo_id: str, file: UploadFile, environment: UploadFile | None = None,
                         db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await _repo(db, repo_id)
    hosts = _hosts(repo)
    doc = await _read_json(file)
    env = await _read_json(environment) if environment is not None else None
    try:
        exchanges, source = parse_postman(doc, hosts, env)
    except IngestFormatError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    result = await import_routes(db, repo_id, exchanges, source)
    return {**result, "source": source}


# The recording proxy is experimental (ADR-014): 404 unless
# FORTKNOXX_EXPERIMENTAL includes "recording_proxy". HAR/Postman imports are not gated.
_proxy_enabled = Depends(require_experimental("recording_proxy"))


@router.post("/repositories/{repo_id}/proxy/start", dependencies=[_proxy_enabled])
async def start_proxy(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await _repo(db, repo_id)
    if await targets_production(db, repo):
        raise HTTPException(status.HTTP_409_CONFLICT, "Recording proxy is not available for production targets")
    existing = _PROXIES.get(repo_id)
    if existing is not None and existing.running:
        raise HTTPException(status.HTTP_409_CONFLICT, "A recording proxy is already running for this repository")
    if existing is not None:  # idle-expired: flush what it captured before replacing it
        await existing.stop()
    try:
        proxy = RecordingProxy(repo, db)
    except ProxyRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    port = await proxy.start()
    _PROXIES[repo_id] = proxy
    return {"port": port, "host": proxy.host}


@router.post("/repositories/{repo_id}/proxy/stop", dependencies=[_proxy_enabled])
async def stop_proxy(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    await _repo(db, repo_id)
    proxy = _PROXIES.pop(repo_id, None)
    if proxy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No recording proxy is running for this repository")
    return await proxy.stop()
