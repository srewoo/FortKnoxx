"""Live scans on the queue: only credential-free requests are queued, and a worker logs in again."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from auth.principal import DEFAULT_TENANT
from services import live_jobs, scan_jobs
from services.live_identities import LiveIdentityError
from tests.api.memdb import MemDB

SCAN = {
    "id": "s1",
    "repo_id": "r1",
    "status": "queued",
    "scan_type": "dast",
    "target_url": "https://app.example.com",
}
OPTIONS = {"profile": "safe", "enable_access_suite": True, "allow_private": False}
TOKENS = {"primary": {"bearer_token": "t1"}, "secondary": {"bearer_token": "t2"}, "admin": None}


class _Tasks:
    def __init__(self):
        self.added = []

    def add_task(self, fn, *args, **kwargs):
        self.added.append((fn, args, kwargs))


@pytest.fixture
def db(monkeypatch):
    mem = MemDB()
    proof = {"host": "app.example.com", "token": "t", "verified_at": datetime.now(UTC).isoformat()}
    mem.repositories.docs.append(
        {
            "id": "r1",
            "target_url": "https://app.example.com",
            "scan_status": "completed",
            "target_environment": "staging",
            "target_verification": proof,
        }
    )

    async def verified(_db, repo_id, target_url):
        return mem.repositories.docs[0], target_url

    monkeypatch.setattr("services.live_authorization.verify_registered_dast_target", verified)
    return mem


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("saved", "inline", "queued"),
    [
        (True, {"primary": None, "secondary": None, "admin": None}, True),  # saved test users
        (False, {"primary": None, "secondary": None, "admin": None}, True),  # no login at all
        (False, TOKENS, False),  # tokens in the request: never stored
        (
            True,
            {"primary": None, "secondary": None, "admin": {"bearer_token": "adm"}},
            False,
        ),  # an admin token alongside
    ],
)
async def test_should_queue_only_a_scan_whose_request_holds_no_login_details(db, saved, inline, queued):
    tasks = _Tasks()

    await live_jobs.start(
        db, tasks, dict(SCAN), dict(OPTIONS), TOKENS, use_saved_identities=saved, inline_users=inline
    )

    stored = db.scans.docs[-1]
    assert ("job" in stored) is queued and (tasks.added == []) is queued
    assert "t1" not in str(stored) and "adm" not in str(stored)
    if queued:
        assert stored["job"] == {
            "kind": "live",
            "priority": 0,
            "attempts": 0,
            "options": OPTIONS,
            "saved_identities": saved,
        }
    else:
        assert tasks.added[0][2]["auth_config"] == TOKENS["primary"]


@pytest.mark.asyncio
async def test_should_refuse_login_details_passed_as_options(db):
    with pytest.raises(ValueError, match="auth_config"):
        await live_jobs.start(
            db, _Tasks(), dict(SCAN), {"auth_config": {"bearer_token": "t1"}}, {}, use_saved_identities=True
        )
    assert db.scans.docs == []


@pytest.mark.asyncio
async def test_a_worker_should_log_the_saved_users_in_again_and_run_the_scan(db, monkeypatch):
    ran = {}

    async def run(_db, **kwargs):
        ran.update(kwargs)

    async def log_in(_db, repo, base):
        return TOKENS

    monkeypatch.setattr(live_jobs, "run_dast_scan", run)
    monkeypatch.setattr(live_jobs, "log_in", log_in)
    scan = {**SCAN, "job": {"kind": "live", "attempts": 1, "options": OPTIONS, "saved_identities": True}}

    await live_jobs.run_live_job(db, scan, db.repositories.docs[0])

    assert ran["auth_config"] == TOKENS["primary"] and ran["secondary_auth_config"] == TOKENS["secondary"]
    assert (ran["scan_id"], ran["enable_access_suite"], ran["profile"]) == ("s1", True, "safe")


@pytest.mark.asyncio
async def test_a_failed_login_should_fail_the_scan_and_leave_the_repository_alone(db, monkeypatch):
    async def refuse(*_):
        raise LiveIdentityError("Test user bob could not log in: HTTP 401")

    async def never(*_a, **_k):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(live_jobs, "log_in", refuse)
    monkeypatch.setattr(live_jobs, "run_dast_scan", never)
    scan = {
        **SCAN,
        "status": "running",
        "job": {"kind": "live", "attempts": 1, "options": OPTIONS, "saved_identities": True},
    }
    db.scans.docs.append(dict(scan))

    await live_jobs.run_live_job(db, scan, db.repositories.docs[0])

    assert (db.scans.docs[0]["status"], db.scans.docs[0]["error_message"]) == (
        "failed",
        "Test user bob could not log in: HTTP 401",
    )
    assert db.repositories.docs[0]["scan_status"] == "completed"


@pytest.mark.asyncio
async def test_the_dispatcher_should_run_a_live_job_without_a_git_token_or_a_second_webhook(db, monkeypatch):
    calls = []

    async def live(_db, scan, repo):
        calls.append("live")

    async def token(*_a, **_k):
        raise AssertionError("a live scan needs no git token")

    async def announce(*_a, **_k):
        calls.append("announce")

    monkeypatch.setattr(scan_jobs, "run_live_job", live)
    monkeypatch.setattr(scan_jobs, "clone_token", token)
    monkeypatch.setattr(scan_jobs, "announce", announce)
    scan = {**SCAN, "tenant_id": DEFAULT_TENANT, "status": "running", "lease": {"worker": "w"},
            "job": {"kind": "live", "attempts": 1}}  # fmt: skip
    db.repositories.docs[0]["tenant_id"] = DEFAULT_TENANT
    db.scans.docs.append(dict(scan))

    await scan_jobs.run_job(db, scan)

    assert calls == ["live"]
