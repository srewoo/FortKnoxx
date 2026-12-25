"""Webhooks: only genuine ones start work, and only for their own repository."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from auth.models import UserRole
from secrets_vault.encryption import EncryptionService
from services import stored_secrets
from services.pull_requests.events import PullRequestEvent, PushEvent, read_event
from tests.api.tenancy_support import issue as _issue
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

SHA = "c" * 40
PULL = {
    "action": "opened", "number": 5, "repository": {"id": 77},
    "pull_request": {"base": {"ref": "main"}, "head": {"ref": "feature", "sha": SHA}},
}  # fmt: skip


@pytest.fixture(autouse=True)
def lasting_key(monkeypatch):
    lasting = EncryptionService(EncryptionService.generate_key())
    for function in (stored_secrets.seal, stored_secrets.unseal):
        monkeypatch.setattr(function, "__defaults__", (lasting,))


@pytest.fixture
def hook(client, db):
    """Pull request checks switched on for acme's repository, whose id on GitHub is 77."""
    db.repositories.docs[0].update(id="github_77", branch="main")
    lead = _issue(db, "acme", UserRole.SECURITY_LEAD)
    path = "/api/repositories/github_77/pull-request-checks"
    created = client.post(path, headers=lead, json={"scan_on_push": True})
    assert created.status_code == 201
    return {**created.json(), "headers": lead, "settings": path}


def _send(client, hook, data, event="pull_request", secret=None):
    body = json.dumps(data).encode()
    signature = hmac.new((secret or hook["secret"]).encode(), body, hashlib.sha256).hexdigest()
    headers = {"X-GitHub-Event": event, "X-Hub-Signature-256": f"sha256={signature}"}
    return client.post(hook["path"], content=body, headers=headers)


def _queued(db):
    return [s for s in db.scans.docs if s.get("job")]


def test_a_pull_request_is_queued_once_for_its_tenant(client, db, hook):
    assert _send(client, hook, PULL).json()["result"] == "queued"
    assert _send(client, hook, PULL).json()["result"] == "already scanned"
    (scan,) = _queued(db)
    assert (scan["tenant_id"], scan["repo_id"], scan["pull_request"]["head_sha"]) == (
        "acme",
        "github_77",
        SHA,
    )


def test_a_wrong_secret_and_an_unknown_address_look_the_same(client, db, hook):
    wrong = _send(client, hook, PULL, secret="guess")
    unknown = _send(client, {**hook, "path": "/api/hooks/git/nope"}, PULL)
    unsigned = client.post(hook["path"], json=PULL, headers={"X-GitHub-Event": "pull_request"})
    assert [r.status_code for r in (wrong, unknown, unsigned)] == [401] * 3
    assert wrong.json() == unknown.json() == unsigned.json()
    assert not _queued(db)


def test_another_repository_with_the_right_secret_is_refused(client, db, hook):
    assert _send(client, hook, {**PULL, "repository": {"id": 78}}).status_code == 400
    assert not _queued(db)


def test_pushes_scan_only_the_repositorys_branch(client, db, hook):
    push = {"repository": {"id": 77}, "ref": "refs/heads/main"}
    assert _send(client, hook, {**push, "ref": "refs/heads/other"}, "push").json() == {"result": "ignored"}
    assert _send(client, hook, push, "push").json()["result"] == "queued"
    assert _send(client, hook, push, "push").json()["result"] == "already queued"
    assert [s["job"]["kind"] for s in _queued(db)] == ["repository"]


@pytest.mark.parametrize(
    ("data", "code"),
    [({"action": "opened"}, 400), ([], 400), ({**PULL, "action": "labeled"}, 202)],
)
def test_other_payloads(client, db, hook, data, code):
    assert _send(client, hook, data).status_code == code
    assert not _queued(db)


def test_a_dangerous_branch_name_is_refused(client, db, hook):
    pull = {**PULL["pull_request"], "base": {"ref": "--upload-pack=x"}}
    assert _send(client, hook, {**PULL, "pull_request": pull}).status_code == 400
    assert not _queued(db)


def test_a_huge_body_is_refused(client, hook):
    assert client.post(hook["path"], content=b"x" * (5 * 1024 * 1024 + 1)).status_code == 413


def test_the_secret_is_shown_once_and_stored_encrypted(client, db, hook):
    assert hook["secret"] not in str(db.repositories.docs)
    shown = client.get(hook["settings"], headers=hook["headers"]).json()
    assert shown == {"enabled": True, "path": hook["path"], "scan_on_push": True}
    listed = client.get("/api/repositories", headers=hook["headers"]).text
    assert "hook_id" not in listed


def test_switching_off_and_renewing_end_the_old_address(client, db, hook):
    renewed = client.post(hook["settings"], headers=hook["headers"], json={}).json()
    assert _send(client, hook, PULL).status_code == 401
    assert _send(client, renewed, PULL).status_code == 202
    assert client.delete(hook["settings"], headers=hook["headers"]).status_code == 204
    assert _send(client, renewed, PULL).status_code == 401


GITLAB_MERGE = {
    "project": {"id": 9},
    "object_attributes": {"iid": 3, "action": "update", "oldrev": "x", "target_branch": "main",
                          "source_branch": "f", "last_commit": {"id": SHA}},
}  # fmt: skip


def test_gitlab_events():
    merge, attributes = {"x-gitlab-event": "Merge Request Hook"}, GITLAB_MERGE["object_attributes"]
    assert read_event(merge, GITLAB_MERGE) == PullRequestEvent("9", 3, "main", "f", SHA)
    only_title = {k: v for k, v in attributes.items() if k != "oldrev"}
    assert read_event(merge, {**GITLAB_MERGE, "object_attributes": only_title}) is None
    push = {"project": {"id": 9}, "ref": "refs/heads/main", "after": SHA}
    assert read_event({"x-gitlab-event": "Push Hook"}, push) == PushEvent("9", "main")
    assert read_event({"x-gitlab-event": "Push Hook"}, {**push, "after": "0" * 40}) is None


def publish_state(client, db, headers) -> str:
    """The commit status the pull request would get now."""
    from services.pull_requests.publish import _state

    return _state(client.get("/api/scans/detail/pr/gate", headers=headers).json())


def test_dismissing_a_finding_updates_the_check(client, db, monkeypatch):
    """Without this a false alarm would block the pull request for good."""
    from services.pull_requests import decision

    told = []

    async def publish(_db, scan_id, repo, token):
        told.append((scan_id, repo["id"], token))

    monkeypatch.setattr(decision, "publish_result", publish)
    common = {"tenant_id": "acme", "repo_id": "repo-1"}
    pull = {"number": 1, "head_sha": SHA}
    db.scans.docs.append(
        {**common, "id": "pr", "status": "completed", "scan_type": "pull_request", "pull_request": pull}
    )
    db.pull_request_findings.docs.append(
        {**common, "id": "f", "scan_id": "pr", "severity": "high", "title": "t", "file_path": "a.py",
         "line_start": 1, "pull_request_role": "new", "fingerprint": "fp"}
    )  # fmt: skip
    dev = _issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])
    stranger = _issue(db, "globex", UserRole.DEVELOPER, repos=["repo-3"])
    body = {"status": "false_positive", "reason": "checked: constant input"}
    assert client.get("/api/scans/detail/pr/gate", headers=dev).json()["passed"] is False
    assert client.patch("/api/findings/f", headers=stranger, json=body).status_code == 404
    asked = client.patch("/api/findings/f", headers=dev, json=body)
    assert asked.status_code == 200
    # The developer's request alone leaves the check failing.
    assert client.get("/api/scans/detail/pr/gate", headers=dev).json()["passed"] is False
    assert publish_state(client, db, dev) == "failure"
    lead = _issue(db, "acme", UserRole.SECURITY_LEAD)
    approve = {"request_id": asked.json()["dismissal"]["id"], "decision": "approve"}
    assert client.post("/api/findings/f/dismissal-review", headers=lead, json=approve).status_code == 200
    assert client.get("/api/scans/detail/pr/gate", headers=dev).json()["passed"] is True
    assert publish_state(client, db, dev) == "success"
    assert told == [("pr", "repo-1", "git-secret-1")] * 2
    assert next(s for s in db.scans.docs if s["id"] == "pr")["vulnerabilities_count"] == 0
