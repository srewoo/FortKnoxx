"""The diff endpoint cannot turn a failing check green."""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi import HTTPException

from api.routes.scan_start import DiffScanRequest, start_diff_scan
from services import scan_jobs, scan_queue
from services.pull_requests import publish
from services.pull_requests.enqueue import enqueue_pull_request
from tests.api.memdb import MemDB
from tests.pull_requests.test_scan import _run

pytestmark = pytest.mark.asyncio

GITHUB = {"id": "github_1", "provider": "github", "url": "https://github.com/o/r.git", "full_name": "o/r"}
HEAD = "a" * 40
FINDING = {"id": "f1", "severity": "high", "title": "t", "file_path": "a.py", "line_start": 1,
           "fingerprint": "abc", "pull_request_role": "new"}  # fmt: skip


@pytest.mark.parametrize("head", ["sha", "feature", "main"])
async def test_base_equal_to_head_is_refused(origin, repo, head):
    sha = origin.commit(a="1")
    origin.git("branch", "feature")
    db = MemDB()
    await db.repositories.insert_one(repo)
    body = {"commit_sha": sha} if head == "sha" else {"branch": head}
    with pytest.raises(HTTPException) as refused:
        await start_diff_scan(repo["id"], DiffScanRequest(base="main", **body), db=db, git=None)
    assert refused.value.status_code == 400 and not db.scans.docs


async def test_a_head_the_base_already_contains_does_not_pass(origin, repo):
    old = origin.commit(a="1")
    origin.commit(a="2")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=old)
    assert scan["status"] == "failed" and "no changes" in scan["error_message"]


async def test_a_different_branch_is_accepted(origin, repo):
    origin.commit(a="1")
    origin.git("checkout", "-q", "-b", "feature")
    origin.commit(a="2")
    db = MemDB()
    await db.repositories.insert_one(repo)
    queued = await start_diff_scan(repo["id"], DiffScanRequest(branch="feature"), db=db, git=None)
    assert db.scans.docs[0]["id"] == queued["scan_id"]
    assert db.scans.docs[0]["pull_request"]["source"] == "api"


class Host:
    def __init__(self, base="main", head=HEAD):
        self.base, self.head, self.statuses, self.comments = base, head, [], []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path.endswith("/pulls/7"):
            return httpx.Response(200, json={"base": {"ref": self.base}, "head": {"sha": self.head}})
        if "/statuses/" in path:
            self.statuses.append(json.loads(request.content)["state"])
        if request.method == "GET":
            return httpx.Response(200, json=[])
        if "comments" in path:
            self.comments.append(path)
        return httpx.Response(201, json={})


def _doc(scan_id, source, *, status="completed", base="main", profile=None, started="1"):
    pull = {"number": 7, "head_sha": HEAD, "base_ref": base, "source": source}
    return {"id": scan_id, "repo_id": "github_1", "scan_type": "pull_request", "status": status,
            "pull_request": pull, "profile": profile, "started_at": started, "commit_sha": HEAD}  # fmt: skip


async def _publish(monkeypatch, host, *scans, findings=(), target="manual"):
    db = MemDB()
    for scan in scans:
        await db.scans.insert_one(scan)
    for finding in findings:
        await db.pull_request_findings.insert_one(dict(finding))
    monkeypatch.setattr(publish, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(host)))
    await publish.publish_result(db, target, GITHUB, "token")
    stored = await db.scans.find_one({"id": target})
    return stored["pull_request"].get("report_error")


async def test_the_pull_requests_own_base_is_published(monkeypatch):
    host = Host()
    assert await _publish(monkeypatch, host, _doc("manual", "api")) is None
    assert host.statuses == ["success"]


@pytest.mark.parametrize("host", [Host(base="release"), Host(head="b" * 40)])
async def test_another_base_or_commit_is_not_published(monkeypatch, host):
    reason = await _publish(monkeypatch, host, _doc("manual", "api"))
    assert reason and not host.statuses and not host.comments


@pytest.mark.parametrize("status", ["completed", "running", "queued", "failed", "cancelled"])
async def test_a_failing_webhook_check_is_never_turned_green(monkeypatch, status):
    hooked = _doc("hook", "webhook", status=status)
    found = [{**FINDING, "scan_id": "hook"}] if status == "completed" else []
    host = Host()
    reason = await _publish(monkeypatch, host, hooked, _doc("manual", "api", started="2"), findings=found)
    assert "webhook" in reason and not host.statuses and not host.comments


async def test_a_passing_webhook_check_allows_a_passing_manual_one(monkeypatch):
    host = Host()
    hooked = _doc("hook", "webhook")
    assert await _publish(monkeypatch, host, hooked, _doc("manual", "api", started="2")) is None
    assert host.statuses == ["success"]


async def test_a_failing_manual_diff_may_be_published(monkeypatch):
    host = Host()
    found = [{**FINDING, "scan_id": "manual"}]
    assert await _publish(monkeypatch, host, _doc("manual", "api"), findings=found) is None
    assert host.statuses == ["failure"]


async def test_a_weaker_profile_cannot_pass_what_the_default_check_fails(monkeypatch):
    host = Host()
    found = [{**FINDING, "scan_id": "manual"}]
    reason = await _publish(monkeypatch, host, _doc("manual", "api", profile="quick"), findings=found)
    assert "profile" in reason and not host.statuses


async def test_the_webhook_scan_itself_is_published_without_asking(monkeypatch):
    host = Host(base="other")
    assert await _publish(monkeypatch, host, _doc("manual", "webhook")) is None
    assert host.statuses == ["success"]


async def test_a_manual_diff_never_says_pending_or_error(monkeypatch):
    host = Host()
    monkeypatch.setattr(publish, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(host)))
    db = MemDB()
    scan = _doc("manual", "api", status="queued")
    await db.scans.insert_one(scan)
    await db.repositories.insert_one(GITHUB)

    async def token(*_):
        return "token"

    monkeypatch.setattr(publish, "clone_token", token)
    await publish.publish_pending(db, scan, GITHUB, "token")
    await publish.publish_ended(db, None, scan)
    assert not host.statuses


async def test_a_manual_diff_does_not_replace_the_webhook_scan():
    db, target = MemDB(), {"id": "r", "branch": "main"}
    ask = {"base_ref": "main", "head_sha": HEAD, "number": 7}
    manual, _ = await enqueue_pull_request(db, target, **{**ask, "base_ref": "weird"})
    hooked, is_new = await enqueue_pull_request(db, target, **ask, source="webhook")
    assert is_new and hooked != manual
    assert await enqueue_pull_request(db, target, **ask, source="webhook") == (hooked, False)
    # An older commit pushed through the API must not cancel the webhook's scan.
    await enqueue_pull_request(db, target, **{**ask, "head_sha": "b" * 40})
    assert {s["id"]: s["status"] for s in db.scans.docs}[hooked] == "queued"
    other_base, is_new = await enqueue_pull_request(db, target, **ask)
    assert is_new and other_base != manual


async def test_the_webhook_marks_its_scans():
    from api.routes.git_hooks import _start
    from services.pull_requests.events import PullRequestEvent

    db = MemDB()
    await _start(db, {"id": "r", "branch": "main"}, PullRequestEvent("1", 7, "main", "f", HEAD))
    assert db.scans.docs[0]["pull_request"]["source"] == "webhook"
    assert scan_queue and scan_jobs
