"""The queued scan and the orchestrator itself hold to the same rules as the route."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from services import live_jobs
from services.dast_orchestrator import run_dast_scan
from tests.api.live_target_support import PUBLIC, approval, closed_wire, prove, register  # noqa: F401
from tests.api.tenancy_support import tenancy_db  # noqa: F401 - fixtures

pytestmark = pytest.mark.asyncio
OPTIONS = {"profile": "safe", "enable_write_access": True}


def _queued(db, **extra):
    scan = {"id": "live-1", "repo_id": "repo-1", "status": "running", "target_url": PUBLIC,
            "job": {"kind": "live", "options": dict(OPTIONS), "saved_identities": False}, **extra}  # fmt: skip
    db.scans.docs.append(dict(scan))
    return scan


@pytest.mark.parametrize("change", ["proof_gone", "became_production", "target_removed", "approval_revoked"])
async def test_a_worker_should_check_again_before_it_runs(db, wire, change):
    repo = register(db)
    prove(db)
    extra = {}
    if change == "proof_gone":
        del repo["target_verification"]
    elif change == "became_production":
        repo["target_environment"] = "production"
    elif change == "target_removed":
        del repo["target_url"]
    else:
        repo["target_environment"] = "production"
        extra = {"authorization_id": approval(db, ["dast", "dast_write"])}
        db.approvals.docs[0]["revoked_at"] = "2026-12-01T00:00:00+00:00"

    await live_jobs.run_live_job(db, _queued(db, **extra), repo)

    assert wire == [] and db.scans.docs[-1]["status"] == "failed"
    assert db.scans.docs[-1]["error_message"]


async def test_a_worker_should_run_with_the_steps_the_approval_still_names(db, wire):
    repo = register(db, target_environment="production")
    prove(db)

    await live_jobs.run_live_job(db, _queued(db, authorization_id=approval(db, ["dast", "dast_write"])), repo)

    assert wire[-1]["production_steps"] == ["dast_write"] and wire[-1]["allow_private"] is False


def _target_app(seen: list[str]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        if request.url.path == "/":
            return httpx.Response(200, html='<script src="/app.js"></script>')
        if request.url.path == "/app.js":
            return httpx.Response(200, text='fetch("/api/things")')
        return httpx.Response(200 if request.method == "GET" else 201, json={"id": 7})

    return httpx.MockTransport(handler)


async def _scan(db, monkeypatch, **options):
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _no_process)
    seen: list[str] = []
    db.scans.docs.append({"id": "s-x", "repo_id": "repo-1", "status": "queued"})
    async with httpx.AsyncClient(transport=_target_app(seen)) as client:
        result = await run_dast_scan(db, scan_id="s-x", repo_id="repo-1", target_url=PUBLIC, http_client=client,
                                     probe_paths=["/api/things/1"], auth_config={"bearer_token": "a"},
                                     secondary_auth_config={"bearer_token": "b"}, **options)  # fmt: skip
    return result, seen


async def _no_process(*args, **_kwargs):
    raise AssertionError(f"a tool was started: {args[0]}")


ATTACKS = {"enable_write_access": True, "enable_nosql": True, "enable_jwt_tampering": True}


async def test_the_orchestrator_should_stay_read_only_on_production(db, wire, monkeypatch):
    register(db, target_environment="production")

    result, seen = await _scan(db, monkeypatch, **ATTACKS)

    writes = [s for s in seen if not s.startswith(("GET ", "HEAD ", "OPTIONS "))]
    assert [w for w in writes if "graphql" not in w] == [], writes
    skipped = {r["name"] for r in result["coverage_ledger"]["scanners_failed_or_skipped"]}
    assert {"WriteAccessProbe", "NoSqlProbe", "JwtProbe"} <= skipped and result["status"] == "partial"


async def test_the_orchestrator_should_not_run_recon_on_production_unapproved(db, wire, monkeypatch):
    register(db, target_environment="production")

    result, seen = await _scan(db, monkeypatch, scan_type="recon_nuclei")

    assert seen == [] and result["status"] == "failed" and "dast_active" in result["reason"]


async def test_the_orchestrator_should_keep_write_checks_on_staging(db, wire, monkeypatch):
    register(db)

    _result, seen = await _scan(db, monkeypatch, enable_write_access=True)

    assert any(s.startswith("POST /api/things") for s in seen), seen
