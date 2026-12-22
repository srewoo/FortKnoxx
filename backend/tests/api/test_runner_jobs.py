"""Runner job dispatch, capability matching and signed envelopes (SIE gap item 4)."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import runner_jobs as runner_job_routes
from api.routes import runners as runner_routes
from auth.models import UserRole
from auth.principal import Principal
from db_client.tenant_scope import TenantDatabase
from services import job_signing
from tests.api.memdb import MemDB

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "apps" / "local-runner" / "src"))
from fortknoxx_runner.envelope import JobVerificationError, verify_envelope  # noqa: E402

ENROLL = "enroll-secret-123"


@pytest.fixture(autouse=True)
def signing_key(monkeypatch):
    raw = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    monkeypatch.setenv("FORTKNOXX_JOB_SIGNING_KEY", base64.b64encode(raw).decode())
    monkeypatch.setenv("FORTKNOXX_RUNNER_ENROLLMENT_TOKENS", ENROLL)
    job_signing._private_key.cache_clear()
    yield
    job_signing._private_key.cache_clear()


@pytest.fixture
def env():
    db = MemDB()
    db.repositories.docs.append(
        {
            "id": "repo-1",
            "tenant_id": "default",
            "url": "https://git.internal/svc.git",
            "branch": "main",
            "access_token": "never-leaves-the-server",
        }
    )
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(runner_routes.router)
    router.include_router(runner_job_routes.router)
    app.include_router(router)
    # The operator side goes through the real tenant scoping, so jobs carry a tenant.
    operator = Principal(token_id="op", role=UserRole.ADMIN)
    app.dependency_overrides[deps.get_db] = lambda: TenantDatabase(db, operator)
    app.dependency_overrides[deps.get_system_db] = lambda: db
    return TestClient(app), db


def _enroll(client, scanners, zone="internal", max_jobs=2):
    body = client.post(
        "/api/runners/enroll",
        json={
            "runner_name": "r",
            "enrollment_token": ENROLL,
            "network_zone": zone,
            "scanners": scanners,
            "capabilities": ["repository"],
            "max_concurrent_jobs": max_jobs,
        },
    ).json()
    return body, {"Authorization": f"Bearer {body['runner_token']}"}


def test_should_enqueue_job_without_leaking_repository_token(env):
    client, db = env
    resp = client.post("/api/scans/repo-1/runner-job", json={"profile": "quick"})
    assert resp.status_code == 201
    job = db.scan_jobs.docs[0]
    assert job["required_scanners"] == ["gitleaks", "semgrep"]  # from the quick profile
    assert "never-leaves-the-server" not in str(job)
    assert db.scans.docs[0]["status"] == "queued"
    assert client.post("/api/scans/nope/runner-job", json={}).status_code == 404
    assert (
        client.post("/api/scans/repo-1/runner-job", json={"required_scanners": ["$(rm)"]}).status_code == 422
    )


def test_should_only_hand_jobs_to_runners_with_required_scanners(env):
    client, db = env
    client.post("/api/scans/repo-1/runner-job", json={"required_scanners": ["semgrep", "zap"]})
    _, weak = _enroll(client, ["semgrep"])
    assert client.post("/api/runners/jobs/claim", json={}, headers=weak).json()["job"] is None
    strong_body, strong = _enroll(client, ["semgrep", "zap"])
    claim = client.post("/api/runners/jobs/claim", json={}, headers=strong).json()
    assert claim["job"]["status"] == "assigned"
    assert db.scans.docs[0]["status"] == "assigned"

    # The backend's envelope verifies with the runner's own verifier.
    envelope = verify_envelope(
        claim["envelope"],
        public_key_b64=strong_body["job_signing_public_key"],
        runner_id=strong_body["runner_id"],
        network_zone="internal",
        scanners=["semgrep", "zap"],
        capabilities=["repository"],
    )
    assert envelope["job_id"] == claim["job"]["id"]
    with pytest.raises(JobVerificationError):
        verify_envelope(
            {**claim["envelope"], "scan_id": "other"},
            public_key_b64=strong_body["job_signing_public_key"],
            runner_id=strong_body["runner_id"],
            network_zone="internal",
            scanners=["semgrep", "zap"],
            capabilities=["repository"],
        )


def test_should_not_hand_jobs_across_network_zones(env):
    client, _ = env
    client.post("/api/scans/repo-1/runner-job", json={"network_zone": "pci"})
    _, internal = _enroll(client, ["semgrep"], zone="internal")
    assert client.post("/api/runners/jobs/claim", json={}, headers=internal).json()["job"] is None


def test_should_respect_max_concurrent_jobs(env):
    client, _ = env
    for _ in range(2):
        client.post("/api/scans/repo-1/runner-job", json={})
    _, auth = _enroll(client, ["semgrep"], max_jobs=1)
    assert client.post("/api/runners/jobs/claim", json={}, headers=auth).json()["job"] is not None
    second = client.post("/api/runners/jobs/claim", json={}, headers=auth).json()
    assert second["job"] is None and "max_concurrent_jobs" in second["reason"]
