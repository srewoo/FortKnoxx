"""Reporting on GitHub and GitLab, against small stand-ins for their APIs."""

from __future__ import annotations

import json

import httpx
import pytest

from services.pull_requests import publish
from services.pull_requests.report import MARKER, plain
from tests.api.memdb import MemDB

GITHUB = {"id": "github_1", "provider": "github", "url": "https://github.com/o/r.git", "full_name": "o/r"}
GITLAB = {
    "id": "gitlab_1",
    "provider": "gitlab",
    "url": "https://git.acme.io/g/s/r.git",
    "full_name": "g/s/r",
}
BAD = {
    "id": "f1", "scan_id": "s", "severity": "high", "title": "SQL injection | @team <b>x</b>", "file_path": "a.py",
    "line_start": 5, "fingerprint": "abc", "pull_request_role": "new", "description": "see https://evil.example",
}  # fmt: skip


class Server:
    """Remembers comments; ``refuse`` lists path fragments it answers with 403."""

    def __init__(self, refuse=(), comments=()):
        self.refuse, self.comments, self.calls = refuse, list(comments), []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, body = request.url.raw_path.decode().split("?")[0], request.content
        data = json.loads(body) if body else None
        self.calls.append((request.method, str(request.url.host), path, data, dict(request.headers)))
        if any(part in f"{request.method} {path}" for part in self.refuse):
            return httpx.Response(403)
        if request.method == "GET":
            if path.endswith("/merge_requests/7"):
                return httpx.Response(
                    200, json={"diff_refs": {"base_sha": "b", "start_sha": "b", "head_sha": "h"}}
                )
            return httpx.Response(200, json=self.comments)
        if data and "body" in data and request.method == "POST":
            self.comments.append({"id": len(self.comments) + 1, "body": data["body"]})
        return httpx.Response(201, json={})

    def sent(self, method, end):
        return [c[3] for c in self.calls if c[0] == method and c[2].endswith(end)]


async def _publish(monkeypatch, server, repo, *findings, status="completed", **scan):
    db = MemDB()
    pull = {"number": 7, "head_sha": "h" * 40}
    doc = {
        "id": "s",
        "repo_id": repo["id"],
        "scan_type": "pull_request",
        "status": status,
        "pull_request": pull,
    }
    await db.scans.insert_one({**doc, "commit_sha": "h" * 40, **scan})
    await db.pull_request_findings.insert_many(list(findings))
    monkeypatch.setattr(publish, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(server)))
    await publish.publish_result(db, "s", repo, "secret-token")
    return (await db.scans.find_one({"id": "s"}))["pull_request"].get("report_error")


@pytest.mark.asyncio
async def test_github_blocks_and_explains(monkeypatch):
    server = Server()
    assert await _publish(monkeypatch, server, GITHUB, BAD) is None
    (status,) = server.sent("POST", f"/statuses/{'h' * 40}")
    assert (status["state"], status["description"]) == (
        "failure",
        "1 new security problem to fix before merging",
    )
    (summary,) = server.sent("POST", "/issues/7/comments")
    assert summary["body"].startswith(MARKER) and "a.py:5" in summary["body"]
    assert "@team" not in summary["body"] and "<b>" not in summary["body"]
    (line,) = server.sent("POST", "/pulls/7/comments")
    assert (line["path"], line["line"], line["commit_id"]) == ("a.py", 5, "h" * 40)
    assert "https://evil" not in line["body"]
    assert {c[1] for c in server.calls} == {"api.github.com"}


@pytest.mark.asyncio
async def test_a_second_scan_updates_instead_of_repeating(monkeypatch):
    server = Server()
    await _publish(monkeypatch, server, GITHUB, BAD)
    await _publish(monkeypatch, server, GITHUB, BAD)
    assert len(server.sent("POST", "/issues/7/comments")) == 1
    assert len(server.sent("PATCH", "/issues/comments/1")) == 1
    assert len(server.sent("POST", "/pulls/7/comments")) == 1


@pytest.mark.asyncio
async def test_gitlab_on_its_own_server(monkeypatch):
    server = Server()
    assert await _publish(monkeypatch, server, GITLAB, BAD) is None
    (status,) = server.sent("POST", f"/statuses/{'h' * 40}")
    assert status["state"] == "failed"
    (line,) = server.sent("POST", "/merge_requests/7/discussions")
    assert line["position"]["new_line"] == 5 and line["position"]["base_sha"] == "b"
    assert {c[1] for c in server.calls} == {"git.acme.io"}
    assert all("/projects/g%2Fs%2Fr/" in c[2] for c in server.calls)
    assert all(c[4]["private-token"] == "secret-token" for c in server.calls)


@pytest.mark.asyncio
async def test_nothing_found_means_a_green_status_and_no_comment(monkeypatch):
    server = Server()
    await _publish(monkeypatch, server, GITHUB)
    assert server.sent("POST", f"/statuses/{'h' * 40}")[0]["state"] == "success"
    assert not server.comments


@pytest.mark.asyncio
async def test_older_findings_never_block(monkeypatch):
    server = Server()
    await _publish(monkeypatch, server, GITHUB, {**BAD, "pull_request_role": "related"})
    assert server.sent("POST", f"/statuses/{'h' * 40}")[0]["state"] == "success"
    assert "Older code" in server.comments[0]["body"]
    assert not server.sent("POST", "/pulls/7/comments")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scan", "text"),
    [
        ({"status": "partial", "status_reasons": [{"scanner": "semgrep", "reason": "failed"}]}, "semgrep"),
        ({"status": "failed", "error_message": "Branch 'x' does not exist"}, "does not exist"),
    ],
)
async def test_an_incomplete_scan_is_never_green(monkeypatch, scan, text):
    server = Server()
    await _publish(monkeypatch, server, GITHUB, **scan)
    status = server.sent("POST", f"/statuses/{'h' * 40}")[0]
    assert status["state"] == "error" and text in status["description"]


@pytest.mark.asyncio
async def test_a_token_that_may_not_write_is_reported_on_the_scan(monkeypatch):
    error = await _publish(monkeypatch, Server(refuse=("/statuses/",)), GITHUB, BAD)
    assert "permission" in error and "secret-token" not in error


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [b"<html>", b"[]", b"null", b"3"])
async def test_a_strange_answer_never_changes_the_result(monkeypatch, answer):
    def strange(request):
        return httpx.Response(200, content=answer)

    for repo in (GITHUB, GITLAB, {k: v for k, v in GITLAB.items() if k != "full_name"}):
        await _publish(monkeypatch, strange, repo, BAD)


@pytest.mark.asyncio
async def test_a_scan_without_a_result_does_not_stay_pending(monkeypatch):
    db, server = MemDB(), Server()
    await db.repositories.insert_one({**GITHUB, "access_token": "t"})
    scan = {"id": "s", "repo_id": "github_1", "status": "cancelled", "error_message": "The scan was cancelled",
            "pull_request": {"number": 7, "head_sha": "h" * 40}}  # fmt: skip
    await db.scans.insert_one(scan)
    monkeypatch.setattr(publish, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(server)))
    await publish.publish_ended(db, None, scan)
    (status,) = server.sent("POST", f"/statuses/{'h' * 40}")
    assert (status["state"], status["description"]) == ("error", "The scan was cancelled")


@pytest.mark.asyncio
async def test_someone_elses_comment_with_our_marker(monkeypatch):
    server = Server(refuse=("PATCH",), comments=[{"id": 9, "body": MARKER + " fake"}])
    assert await _publish(monkeypatch, server, GITHUB, BAD) is None
    assert len(server.sent("POST", "/issues/7/comments")) == 1


@pytest.mark.parametrize("text", ["a|b\n|c", "<img src=x>", "[x](https://a.b)", "@all", "`rm`", "![x](y)"])
def test_untrusted_text_is_inert(text):
    out = plain(text)
    assert "\n" not in out and "<" not in out and "://" not in out and "@a" not in out
    assert not any(f"{c}" in out.replace(f"\\{c}", "") for c in "|`[]()!")
