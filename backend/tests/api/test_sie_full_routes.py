"""Tests for remaining SIE REST routes: cancel, verify, diff, api-scan, attack-surface, webhooks, runners."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import runners as runner_routes
from api.routes import scans as scan_routes
from api.routes import webhooks as webhook_routes


class _MemCol:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def _matches(self, doc: dict[str, Any], query: dict[str, Any]) -> bool:
        for k, v in query.items():
            val = doc.get(k)
            if isinstance(v, dict) and "$in" in v:
                if val not in v["$in"]:
                    return False
            elif val != v:
                return False
        return True

    def find(self, query: dict[str, Any] | None = None, projection=None):
        matched = [dict(d) for d in self.docs if self._matches(d, query or {})]
        if projection and projection.get("secret") == 0:
            for d in matched:
                d.pop("secret", None)

        class _Cursor:
            async def to_list(self, _n: int = 1000) -> list[dict[str, Any]]:
                return matched

        return _Cursor()

    async def find_one(self, query: dict[str, Any], projection=None) -> dict[str, Any] | None:
        for d in self.docs:
            if self._matches(d, query):
                return dict(d)
        return None

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.docs.append(dict(doc))

    async def insert_many(self, docs: list[dict[str, Any]]) -> None:
        for d in docs:
            self.docs.append(dict(d))

    async def update_one(self, query: dict[str, Any], update: dict[str, Any]) -> None:
        for d in self.docs:
            if self._matches(d, query):
                d.update(update.get("$set", {}))
                return

    async def find_one_and_update(self, query, update, projection=None, return_document=None):
        for d in self.docs:
            if self._matches(d, query):
                d.update(update.get("$set", {}))
                return dict(d)
        return None

    async def delete_many(self, query: dict[str, Any]):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not self._matches(d, query)]
        return SimpleNamespace(deleted_count=before - len(self.docs))

    async def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> None:
        for d in self.docs:
            if self._matches(d, query):
                d.update(update.get("$set", {}))

    async def delete_one(self, query: dict[str, Any]):
        for i, d in enumerate(self.docs):
            if self._matches(d, query):
                del self.docs[i]
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)


@pytest.fixture
def sie_db():
    return SimpleNamespace(
        scans=_MemCol(),
        scan_jobs=_MemCol(),
        vulnerabilities=_MemCol(),
        repositories=_MemCol(),
        webhooks=_MemCol(),
        runners=_MemCol(),
    )


@pytest.fixture
def sie_client(sie_db):
    app = FastAPI()
    api_router = APIRouter(prefix="/api")
    api_router.include_router(scan_routes.router)
    api_router.include_router(webhook_routes.router)
    api_router.include_router(runner_routes.router)
    app.include_router(api_router)
    app.dependency_overrides[deps.get_db] = lambda: sie_db
    with TestClient(app) as c:
        yield c


def test_cancel_and_verify_scan(sie_client, sie_db):
    sie_db.scans.docs.append({"id": "s-1", "repo_id": "r-1", "status": "running", "started_at": "2026-05-04T00:00:00+00:00"})
    sie_db.vulnerabilities.docs.append({"id": "v-1", "scan_id": "s-1", "repo_id": "r-1"})

    assert sie_client.post("/api/scans/s-1/verify", json={"finding_ids": ["v-1"], "verification_mode": "destructive"}).status_code == 400
    assert sie_client.post("/api/scans/s-1/verify", json={"finding_ids": ["v-1"], "environment": "production"}).status_code == 403

    v_resp = sie_client.post("/api/scans/s-1/verify", json={"finding_ids": ["v-1"], "environment": "staging"})
    assert v_resp.status_code == 200
    assert v_resp.json()["status"] == "pending_validation"

    c_resp = sie_client.post("/api/scans/s-1/cancel")
    assert c_resp.status_code == 200
    assert c_resp.json()["status"] == "cancelled"


def test_diff_api_scan_and_attack_surface(sie_client, sie_db):
    sie_db.repositories.docs.append(
        {
            "id": "r-1",
            "name": "payments",
            "target_url": "https://staging.example.com",
            "openapi_url": "https://staging.example.com/openapi.json",
        }
    )

    d_resp = sie_client.post("/api/scans/r-1/diff", json={"branch": "feat/auth", "changed_files": ["auth.py"]})
    assert d_resp.status_code == 200
    assert d_resp.json()["scan_type"] == "diff"

    assert sie_client.post("/api/scans/r-1/api-scan", json={"target_url": "http://127.0.0.1:8080"}).status_code == 400

    surf = sie_client.get("/api/repositories/r-1/attack-surface")
    assert surf.status_code == 200
    assert surf.json()["target_url"] == "https://staging.example.com"

    # Recon rejects disallowed/traversal templates
    bad_tpl = sie_client.post("/api/scans/r-1/recon", json={"templates": ["../evil/exploit.yaml"]})
    assert bad_tpl.status_code == 400
    bad_cat = sie_client.post("/api/scans/r-1/recon", json={"templates": ["network/dos/"]})
    assert bad_cat.status_code == 400


def test_webhook_crud_blocks_ssrf(sie_client, monkeypatch):
    import socket

    def _public_dns(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("services.target_guard.socket.getaddrinfo", _public_dns)
    assert sie_client.post("/api/webhooks", json={"url": "http://169.254.169.254/hook"}).status_code == 400
    create = sie_client.post("/api/webhooks", json={"url": "https://hooks.example.com/sie", "secret": "s1"})
    assert create.status_code == 200
    hook_id = create.json()["id"]

    listed = sie_client.get("/api/webhooks").json()
    assert len(listed) == 1
    assert "secret" not in listed[0]

    assert sie_client.delete(f"/api/webhooks/{hook_id}").status_code == 200


ENROLL_SECRET = "enroll-secret-123456"


@pytest.fixture
def runner_env(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_RUNNER_ENROLLMENT_TOKENS", ENROLL_SECRET)


def _enroll(client, zone="internal"):
    resp = client.post(
        "/api/runners/enroll",
        json={"runner_name": "corp-runner", "enrollment_token": ENROLL_SECRET, "network_zone": zone},
    )
    assert resp.status_code == 200
    body = resp.json()
    return body["runner_id"], {"Authorization": f"Bearer {body['runner_token']}"}


def _queue_job(db, job_id="job-1", scan_id="s-run", repo_id="r-1"):
    db.scans.docs.append({"id": scan_id, "repo_id": repo_id, "status": "queued", "started_at": "2026-05-04T00:00:00+00:00"})
    db.scan_jobs.docs.append({"id": job_id, "scan_id": scan_id, "repo_id": repo_id, "status": "queued", "network_zone": "internal"})


def test_runner_lifecycle_and_data_handling_modes(sie_client, sie_db, runner_env):
    runner_id, auth = _enroll(sie_client)
    assert sie_db.runners.docs[0]["token_hash"] != auth["Authorization"].split()[1]  # only the hash is stored
    _queue_job(sie_db)

    claim = sie_client.post("/api/runners/jobs/claim", json={"runner_id": runner_id}, headers=auth)
    assert claim.status_code == 200
    assert claim.json()["job"]["id"] == "job-1"

    hb = sie_client.post("/api/runners/heartbeat", json={"active_job_ids": ["job-1"]}, headers=auth)
    assert hb.status_code == 200
    assert hb.json()["cancel_job_ids"] == []

    body = {
        "scan_id": "s-run",
        "idempotency_key": "idem-1",
        "status": "completed",
        "data_handling": "local_only",
        "findings": [{"id": "f1", "code_snippet": "SECRET"}],
    }
    res = sie_client.post("/api/runners/jobs/job-1/result", json=body, headers=auth)
    assert res.status_code == 200
    assert res.json()["stored_findings"] == 0

    res2 = sie_client.post("/api/runners/jobs/job-1/result", json=body, headers=auth)
    assert res2.json()["deduplicated"] is True


def test_should_reject_enrollment_when_secret_is_wrong(sie_client, runner_env):
    resp = sie_client.post("/api/runners/enroll", json={"runner_name": "x", "enrollment_token": "anything-long-enough"})
    assert resp.status_code == 401


def test_should_close_enrollment_when_no_secret_configured(sie_client, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_RUNNER_ENROLLMENT_TOKENS", raising=False)
    monkeypatch.delenv("FORTKNOXX_RUNNER_ENROLLMENT_TOKEN_HASHES", raising=False)
    resp = sie_client.post("/api/runners/enroll", json={"runner_name": "x", "enrollment_token": ENROLL_SECRET})
    assert resp.status_code == 401


@pytest.mark.parametrize("path", ["/api/runners/heartbeat", "/api/runners/jobs/claim"])
def test_should_reject_runner_calls_without_valid_token(sie_client, runner_env, path):
    runner_id, _ = _enroll(sie_client)
    assert sie_client.post(path, json={"runner_id": runner_id}).status_code == 401
    bad = {"Authorization": "Bearer not-a-real-token"}
    assert sie_client.post(path, json={"runner_id": runner_id}, headers=bad).status_code == 401


def test_should_hand_each_job_to_exactly_one_runner(sie_client, sie_db, runner_env):
    _queue_job(sie_db)
    _, auth_a = _enroll(sie_client)
    _, auth_b = _enroll(sie_client)
    first = sie_client.post("/api/runners/jobs/claim", json={}, headers=auth_a).json()["job"]
    second = sie_client.post("/api/runners/jobs/claim", json={}, headers=auth_b).json()["job"]
    assert first["id"] == "job-1"
    assert second is None


def test_should_404_when_runner_submits_for_job_leased_to_another(sie_client, sie_db, runner_env):
    _queue_job(sie_db)
    _, auth_a = _enroll(sie_client)
    _, auth_b = _enroll(sie_client)
    sie_client.post("/api/runners/jobs/claim", json={}, headers=auth_a)
    resp = sie_client.post(
        "/api/runners/jobs/job-1/result",
        json={"idempotency_key": "k", "status": "completed", "findings": [{"id": "fake"}]},
        headers=auth_b,
    )
    assert resp.status_code == 404
    assert sie_db.vulnerabilities.docs == []


def test_should_force_scan_and_repo_ids_from_job_when_storing_findings(sie_client, sie_db, runner_env):
    _queue_job(sie_db)
    _, auth = _enroll(sie_client)
    sie_client.post("/api/runners/jobs/claim", json={}, headers=auth)
    conflict = sie_client.post(
        "/api/runners/jobs/job-1/result",
        json={"scan_id": "someone-elses-scan", "idempotency_key": "k", "status": "completed"},
        headers=auth,
    )
    assert conflict.status_code == 409
    ok = sie_client.post(
        "/api/runners/jobs/job-1/result",
        json={
            "idempotency_key": "k",
            "status": "completed",
            "data_handling": "full",
            "findings": [{"id": "f1", "title": "SQLi", "repo_id": "victim-repo", "is_admin": True}],
        },
        headers=auth,
    )
    assert ok.status_code == 200
    stored = sie_db.vulnerabilities.docs[0]
    assert stored["repo_id"] == "r-1" and stored["scan_id"] == "s-run"
    assert "is_admin" not in stored


def test_should_not_duplicate_findings_when_result_is_retried_after_partial_write(sie_client, sie_db, runner_env):
    _queue_job(sie_db)
    _, auth = _enroll(sie_client)
    sie_client.post("/api/runners/jobs/claim", json={}, headers=auth)
    # Simulate a crash after insert but before the job was marked done.
    sie_db.vulnerabilities.docs.append({"id": "f1", "job_id": "job-1"})
    sie_client.post(
        "/api/runners/jobs/job-1/result",
        json={"idempotency_key": "k", "status": "completed", "data_handling": "full", "findings": [{"id": "f1"}]},
        headers=auth,
    )
    assert len(sie_db.vulnerabilities.docs) == 1


def test_should_not_extend_lease_on_other_runners_jobs(sie_client, sie_db, runner_env):
    _queue_job(sie_db)
    _, auth_a = _enroll(sie_client)
    _, auth_b = _enroll(sie_client)
    sie_client.post("/api/runners/jobs/claim", json={}, headers=auth_a)
    lease = sie_db.scan_jobs.docs[0]["lease_expires_at"]
    sie_db.scan_jobs.docs[0]["status"] = "cancelled"
    hb = sie_client.post("/api/runners/heartbeat", json={"active_job_ids": ["job-1"]}, headers=auth_b)
    assert hb.json()["cancel_job_ids"] == []
    assert sie_db.scan_jobs.docs[0]["lease_expires_at"] == lease
