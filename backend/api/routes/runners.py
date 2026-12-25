"""Hybrid outbound-only Local Runner Dispatch API (SIE Sections 4 & 13).

Trust model:
  * Enrollment requires a shared enrollment secret configured on the server
    (``FORTKNOXX_RUNNER_ENROLLMENT_TOKEN_HASHES`` / ``..._TOKENS``), compared
    in constant time. With none configured, enrollment is closed.
  * Enrollment returns a per-runner secret; only its SHA-256 is stored.
  * Every later call authenticates with ``Authorization: Bearer <runner
    token>``; the runner identity comes from that token, never from the body.
  * A runner may only touch jobs leased to itself, and results are written to
    the job's own scan/repo — body-supplied ids cannot redirect them.
"""

from __future__ import annotations

import hmac
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from pymongo import ReturnDocument

from api import deps
from auth.api_auth import hash_token, stored_token_doc
from auth.principal import DEFAULT_TENANT
from auth.throttle import throttled
from services.job_signing import build_signed_envelope, public_key_b64, runner_can_run

router = APIRouter(tags=["runners"])

_LEASE_SECONDS = 120
_MAX_FINDINGS = 20_000
# Fields a runner may set on a stored finding; scan/repo/runner ids are
# always taken from the server-side job record.
_FINDING_FIELDS = {
    "id", "title", "description", "severity", "confidence", "cwe", "owasp_category",
    "file_path", "line_start", "line_end", "rule_id", "scanner", "category",
    "fingerprint", "remediation", "references", "code_snippet", "snippet", "raw_evidence",
}
_ZONE = r"^[a-z0-9][a-z0-9_-]{0,63}$"
_CLAIM_CANDIDATES = 50


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunnerEnrollRequest(_Strict):
    runner_name: str = Field(min_length=1, max_length=128)
    enrollment_token: str = Field(min_length=8, max_length=512)
    capabilities: list[str] = Field(default_factory=lambda: ["repository", "filesystem"], max_length=32)
    scanners: list[str] = Field(default_factory=lambda: ["semgrep", "trivy", "gitleaks"], max_length=64)
    network_zone: str = Field(default="internal", pattern=_ZONE)
    max_concurrent_jobs: int = Field(default=2, ge=1, le=64)


class RunnerHeartbeatRequest(_Strict):
    runner_id: str | None = None  # accepted for client compatibility; ignored
    active_job_ids: list[str] = Field(default_factory=list, max_length=256)


class RunnerJobClaimRequest(_Strict):
    runner_id: str | None = None  # accepted for client compatibility; ignored


class RunnerJobResultRequest(_Strict):
    runner_id: str | None = None
    scan_id: str | None = None  # must match the job's scan if provided
    idempotency_key: str = Field(min_length=1, max_length=128)
    status: Literal["completed", "partial", "failed"] = "completed"
    data_handling: Literal["full", "metadata_only", "local_only"] = "metadata_only"
    summary: dict[str, int] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list, max_length=_MAX_FINDINGS)
    scanner_runs: list[dict[str, Any]] = Field(default_factory=list, max_length=256)


def _enrollment_hashes() -> set[str]:
    hashes = {h.strip().lower() for h in os.environ.get("FORTKNOXX_RUNNER_ENROLLMENT_TOKEN_HASHES", "").split(",") if h.strip()}
    hashes |= {hash_token(t.strip()) for t in os.environ.get("FORTKNOXX_RUNNER_ENROLLMENT_TOKENS", "").split(",") if t.strip()}
    return hashes


async def _enrollment_tenant(token: str) -> str | None:
    """Tenant this enrollment secret belongs to: the environment secrets are the
    default tenant's; others are issued as ``kind=runner`` tokens."""
    candidate = hash_token(token)
    ok = False
    for known in _enrollment_hashes():
        ok |= hmac.compare_digest(candidate, known)
    if ok:
        return DEFAULT_TENANT
    doc = await stored_token_doc(token)
    return doc["tenant_id"] if doc and doc.get("kind") == "runner" else None


async def current_runner(request: Request, db=Depends(deps.get_system_db)) -> dict[str, Any]:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Runner token required", headers={"WWW-Authenticate": "Bearer"})
    async with throttled(request, token.strip()) as attempt:
        runner = await db.runners.find_one({"token_hash": hash_token(token.strip())}, {"_id": 0})
        if not runner or runner.get("status") == "revoked":
            attempt.reject()
    if not runner or runner.get("status") == "revoked":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid runner token", headers={"WWW-Authenticate": "Bearer"})
    return runner


@router.post("/runners/enroll")
async def enroll_runner(
    payload: RunnerEnrollRequest, request: Request, db=Depends(deps.get_system_db)
) -> dict[str, Any]:
    async with throttled(request, payload.enrollment_token) as attempt:
        tenant_id = await _enrollment_tenant(payload.enrollment_token)
        if tenant_id is None:
            attempt.reject()
    if tenant_id is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid enrollment token")
    runner_id = f"runner_{uuid.uuid4().hex[:12]}"
    runner_token = secrets.token_urlsafe(32)
    await db.runners.insert_one({
        "id": runner_id,
        "tenant_id": tenant_id,
        "name": payload.runner_name,
        "token_hash": hash_token(runner_token),
        "capabilities": payload.capabilities,
        "scanners": payload.scanners,
        "network_zone": payload.network_zone,
        "max_concurrent_jobs": payload.max_concurrent_jobs,
        "status": "online",
        "last_heartbeat_at": datetime.now(UTC).isoformat(),
    })
    return {
        "runner_id": runner_id,
        "runner_token": runner_token,
        "heartbeat_interval_seconds": 30,
        "status": "online",
        # Pinned by the runner; every job envelope must verify against it.
        "job_signing_public_key": public_key_b64(),
        "signature_alg": "ed25519",
    }


@router.post("/runners/heartbeat")
async def runner_heartbeat(
    payload: RunnerHeartbeatRequest, runner=Depends(current_runner), db=Depends(deps.get_system_db)
) -> dict[str, Any]:
    now = datetime.now(UTC)
    lease_expires = (now + timedelta(seconds=_LEASE_SECONDS)).isoformat()
    await db.runners.update_one({"id": runner["id"]}, {"$set": {"status": "online", "last_heartbeat_at": now.isoformat()}})

    cancel_ids: list[str] = []
    for job_id in payload.active_job_ids:
        job = await db.scan_jobs.find_one({"id": job_id, "runner_id": runner["id"]}, {"_id": 0})
        if not job:
            continue  # not ours: never extend another runner's lease
        if job.get("status") == "cancelled":
            cancel_ids.append(job_id)
        else:
            await db.scan_jobs.update_one({"id": job_id, "runner_id": runner["id"]}, {"$set": {"lease_expires_at": lease_expires}})
    return {"runner_id": runner["id"], "lease_expires_at": lease_expires, "cancel_job_ids": cancel_ids}


@router.post("/runners/jobs/claim")
async def claim_runner_job(
    payload: RunnerJobClaimRequest, runner=Depends(current_runner), db=Depends(deps.get_system_db)
) -> dict[str, Any]:
    lease_expires = (datetime.now(UTC) + timedelta(seconds=_LEASE_SECONDS)).isoformat()
    active = await db.scan_jobs.count_documents({"runner_id": runner["id"], "status": {"$in": ["assigned", "running"]}})
    if active >= int(runner.get("max_concurrent_jobs", 2)):
        return {"job": None, "envelope": None, "reason": "max_concurrent_jobs reached"}

    # Capability match (SIE §4.4): only jobs whose required scanners and
    # capabilities this runner declared at enrollment, in its own zone.
    candidates = await db.scan_jobs.find(
        {"status": "queued", "tenant_id": _tenant(runner), "network_zone": runner.get("network_zone", "internal")},
        {"_id": 0},
    ).sort("created_at", 1).limit(_CLAIM_CANDIDATES).to_list(_CLAIM_CANDIDATES)
    for candidate in candidates:
        if not runner_can_run(runner, candidate):
            continue
        # Conditional update keeps the claim atomic: if another runner won the
        # race the status is no longer "queued" and we try the next candidate.
        job = await db.scan_jobs.find_one_and_update(
            {"id": candidate["id"], "status": "queued"},
            {"$set": {"status": "assigned", "runner_id": runner["id"], "lease_expires_at": lease_expires}},
            projection={"_id": 0},
            return_document=ReturnDocument.AFTER,
        )
        if job:
            await db.scans.update_one({"id": job["scan_id"]}, {"$set": {"status": "assigned", "runner_id": runner["id"]}})
            return {"job": job, "envelope": build_signed_envelope(job, runner["id"])}
    return {"job": None, "envelope": None}


def _tenant(doc: dict[str, Any]) -> str:
    return doc.get("tenant_id", DEFAULT_TENANT)


def _sanitise_findings(findings: list[dict[str, Any]], job: dict[str, Any], mode: str, runner_id: str) -> list[dict[str, Any]]:
    if mode == "local_only":
        return []  # never persist raw findings centrally
    drop = {"code_snippet", "snippet", "raw_evidence"} if mode == "metadata_only" else set()
    out = []
    for f in findings:
        clean = {k: v for k, v in f.items() if k in _FINDING_FIELDS and k not in drop}
        clean.update({
            "scan_id": job["scan_id"],
            "repo_id": job.get("repo_id"),
            "job_id": job["id"],
            "source_runner_id": runner_id,
            "tenant_id": _tenant(job),
        })
        out.append(clean)
    return out


@router.post("/runners/jobs/{job_id}/result")
async def submit_runner_result(
    job_id: str, payload: RunnerJobResultRequest, runner=Depends(current_runner), db=Depends(deps.get_system_db)
) -> dict[str, Any]:
    job = await db.scan_jobs.find_one({"id": job_id}, {"_id": 0})
    if not job or job.get("runner_id") != runner["id"] or _tenant(job) != _tenant(runner):
        # 404 (not 403) so runners cannot probe for other tenants' job ids.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan job not found")
    if payload.scan_id and payload.scan_id != job["scan_id"]:
        raise HTTPException(status.HTTP_409_CONFLICT, "scan_id does not match job")
    if job.get("status") in {"completed", "partial", "failed"}:
        if job.get("idempotency_key") == payload.idempotency_key:
            return {"job_id": job_id, "status": job["status"], "deduplicated": True}
        raise HTTPException(status.HTTP_409_CONFLICT, "Result already submitted for this job")

    findings_to_store = _sanitise_findings(payload.findings, job, payload.data_handling, runner["id"])
    # Replace-not-append keyed by job_id: if we crash after inserting but
    # before marking the job done, the runner's retry rewrites the same set
    # instead of duplicating every finding.
    await db.vulnerabilities.delete_many({"job_id": job_id})
    if findings_to_store:
        await db.vulnerabilities.insert_many(findings_to_store)

    now = datetime.now(UTC).isoformat()
    await db.scan_jobs.update_one(
        {"id": job_id, "runner_id": runner["id"]},
        {"$set": {"status": payload.status, "idempotency_key": payload.idempotency_key, "completed_at": now}},
    )
    await db.scans.update_one(
        {"id": job["scan_id"]},
        {"$set": {
            "status": payload.status,
            "data_handling": payload.data_handling,
            "summary": payload.summary,
            "scanner_runs": payload.scanner_runs,
            "completed_at": now,
        }},
    )
    return {"job_id": job_id, "status": payload.status, "stored_findings": len(findings_to_store), "deduplicated": False}
