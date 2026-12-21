"""Tests for outbound-only LocalRunnerAgent."""

from __future__ import annotations

import base64
import json
import secrets
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fortknoxx_runner.agent import LocalRunnerAgent, RunnerConfig
from fortknoxx_runner.envelope import JobVerificationError, canonical_bytes

# Built at runtime so no secret-shaped literal sits in the source.
_DUMMY_ENROLL_TOKEN = "DUMMY_" + secrets.token_hex(8)

_KEY = Ed25519PrivateKey.generate()
PUBLIC_KEY = base64.b64encode(
    _KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
).decode()


def _signed(key=_KEY, **overrides):
    now = datetime.now(UTC)
    env = {
        "job_id": "j-1", "scan_id": "s-1", "repo_id": "repo", "runner_id": "r-1",
        "network_zone": "internal", "data_handling": "metadata_only",
        "required_scanners": ["semgrep"], "required_capabilities": ["repository"],
        "target": {"type": "repository"}, "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=15)).isoformat(),
    }
    env.update(overrides)
    env["signature"] = base64.b64encode(key.sign(canonical_bytes(env))).decode()
    env["signature_alg"] = "ed25519"
    return env


@pytest.mark.asyncio
async def test_local_runner_enroll_heartbeat_claim_and_submit():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/runners/enroll":
            assert request.headers.get("authorization") == "Bearer tok-1"
        if request.url.path == "/api/runners/enroll":
            body = json.loads(request.content)
            assert body["scanners"] == ["semgrep", "trivy", "gitleaks"]  # capabilities are declared
            return httpx.Response(200, json={"runner_id": "r-1", "runner_token": "tok-1",
                                             "job_signing_public_key": PUBLIC_KEY})
        if request.url.path == "/api/runners/heartbeat":
            return httpx.Response(200, json={"cancel_job_ids": []})
        if request.url.path == "/api/runners/jobs/claim":
            return httpx.Response(200, json={"job": {"id": "j-1", "scan_id": "s-1"},
                                             "envelope": _signed(job_id="j-1", scan_id="s-1")})
        if request.url.path == "/api/runners/jobs/j-1/result":
            body = json.loads(request.content)
            assert body["data_handling"] == "metadata_only"
            assert body["idempotency_key"] == "j-1-result"
            return httpx.Response(200, json={"job_id": "j-1", "status": "completed"})
        return httpx.Response(404)

    cfg = RunnerConfig(control_plane_url="https://sie.internal", enrollment_token=_DUMMY_ENROLL_TOKEN)
    async with httpx.AsyncClient(base_url="https://sie.internal", transport=httpx.MockTransport(handler)) as client:
        agent = LocalRunnerAgent(cfg, http_client=client)
        await agent.enroll()
        assert agent.runner_id == "r-1"
        hb = await agent.heartbeat(["j-1"])
        assert hb["cancel_job_ids"] == []
        job = await agent.claim_job()
        assert job["job_id"] == "j-1"
        res = await agent.submit_result(
            job_id="j-1",
            scan_id="s-1",
            status="completed",
            findings=[],
            scanner_runs=[{"name": "Semgrep", "status": "completed"}],
        )
        assert res["status"] == "completed"


def _claiming_agent(envelope, *, pinned=None, served=PUBLIC_KEY):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/runners/enroll":
            return httpx.Response(200, json={"runner_id": "r-1", "runner_token": "tok-1",
                                             "job_signing_public_key": served})
        return httpx.Response(200, json={"job": {"id": "j-1"}, "envelope": envelope})

    cfg = RunnerConfig(control_plane_url="https://sie.internal", enrollment_token=_DUMMY_ENROLL_TOKEN,
                       pinned_public_key=pinned)
    client = httpx.AsyncClient(base_url="https://sie.internal", transport=httpx.MockTransport(handler))
    return LocalRunnerAgent(cfg, http_client=client)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "envelope",
    [
        None,
        {**_signed(), "signature": None},
        {**_signed(), "required_scanners": ["semgrep", "zap"]},  # tampered after signing
        _signed(key=Ed25519PrivateKey.generate()),  # forged by another key
        _signed(expires_at=(datetime.now(UTC) - timedelta(seconds=1)).isoformat()),
        _signed(runner_id="r-other"),
        _signed(network_zone="dmz"),
        _signed(required_scanners=["zap"]),  # runner does not offer it
    ],
    ids=["missing", "unsigned", "tampered", "forged", "expired", "other-runner", "other-zone", "no-scanner"],
)
async def test_should_refuse_jobs_that_fail_verification(envelope):
    agent = _claiming_agent(envelope)
    await agent.enroll()
    with pytest.raises(JobVerificationError):
        await agent.claim_job()


@pytest.mark.asyncio
async def test_should_refuse_enrollment_when_served_key_differs_from_pinned_key():
    other = base64.b64encode(b"x" * 32).decode()
    agent = _claiming_agent(_signed(), pinned=PUBLIC_KEY, served=other)
    with pytest.raises(JobVerificationError):
        await agent.enroll()
