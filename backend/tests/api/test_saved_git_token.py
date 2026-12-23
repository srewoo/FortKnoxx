"""Repositories added and cloned with the token saved in Settings > Git Integrations."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from api import deps
from api.routes import autofix, scan_start
from services import scan_jobs
from services.git_tokens import clone_token, connection_for_url, git_host
from services.scan_pipeline.repo_clone import CloneError, auth_url
from settings.models import GitIntegrationStatus, GitProvider
from tests.api.memdb import MemDB

GITLAB = "https://gitlab.com/group/sub/demo"


class SavedGit:
    """gitlab.com and a self-hosted GitLab are connected; GitHub was disconnected."""

    def __init__(self):
        self.added = []
        self.tokens = {"cloud": "cloud-token", "own": "own-token", "gh": "gh-token"}

    async def get_integrations(self):
        lab, hub = GitProvider.GITLAB, GitProvider.GITHUB
        return [
            GitIntegrationStatus(
                provider=lab, name="own", is_connected=True, base_url="https://git.acme.io/api/v4"
            ),
            GitIntegrationStatus(provider=lab, name="cloud", is_connected=True),
            GitIntegrationStatus(provider=hub, name="gh", is_connected=False),
        ]

    async def get_integration(self, _provider, name=None):
        return {"access_token": self.tokens[name]}

    async def add_repository(self, **kwargs):
        self.added.append(kwargs)
        doc = {"repo_id": "gitlab_1", "name": "demo", "clone_url": f"{GITLAB}.git", "provider": "gitlab"}
        return {"success": True, "repository": doc}


def _repo(url=f"{GITLAB}.git", **extra):
    return {"id": "gitlab_1", "url": url, "branch": "main", "added_via": "git_integration", **extra}


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://www.GitLab.com/a/b", "gitlab.com"),
        ("git@gitlab.com:a/b.git", "gitlab.com"),
        ("https://gitlab.com.evil.com/a/b", "gitlab.com.evil.com"),
        ("https://gitlab.com@evil.com/a/b", "evil.com"),
        ("https://[bad", None),
        ("", None),
        (None, None),
    ],
)
def test_git_host(url, host):
    assert git_host(url) == host


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("url", "name"),
    [
        (GITLAB, "cloud"),
        ("https://git.acme.io/a/b", "own"),
        ("https://gitlab.com.evil.com/a/b", None),
        ("https://github.com/a/b", None),  # disconnected
        ("not a url", None),
    ],
)
async def test_connection_must_match_the_exact_host(url, name):
    assert getattr(await connection_for_url(SavedGit(), url), "name", None) == name


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("repo", "token"),
    [
        (_repo(), "cloud-token"),
        (_repo("https://git.acme.io/a/b.git"), "own-token"),
        (_repo(access_token="typed"), "typed"),
        (_repo(added_via="direct_url"), None),  # public
        (_repo("https://gitlab.com.evil.com/a/b.git"), None),
    ],
)
async def test_clone_token(repo, token):
    assert await clone_token(SavedGit(), repo) == token


@pytest.mark.parametrize(
    ("url", "token", "expected"),
    [
        ("https://github.com/a/b.git", "t", "https://t@github.com/a/b.git"),
        ("https://gitlab.com/a/b.git", "t", "https://oauth2:t@gitlab.com/a/b.git"),
        ("https://git.acme.io/a/b.git", "t", "https://oauth2:t@git.acme.io/a/b.git"),
        ("http://git.acme.io/a/b.git", "t", "http://git.acme.io/a/b.git"),  # never in clear text
        ("https://github.com/a/b.git", None, "https://github.com/a/b.git"),
    ],
)
def test_auth_url(url, token, expected):
    assert auth_url(url, token) == expected


@pytest.mark.asyncio
async def test_scan_clones_with_the_renewed_saved_token(monkeypatch):
    db, git, used = MemDB(), SavedGit(), []
    await db.repositories.insert_one(_repo())

    async def clone(_url, token, _branch, _name):
        used.append(token)
        raise CloneError("stop here")

    monkeypatch.setattr(scan_jobs, "clone_repository", clone)
    monkeypatch.setattr(deps.state, "git_integration_service", git)
    for token in ("cloud-token", "renewed"):
        git.tokens["cloud"] = token
        await scan_start.start_scan("gitlab_1", db=db, git=git)
        db.scans.docs[-1]["tenant_id"] = "default"
        db.repositories.docs[0]["tenant_id"] = "default"
        await scan_jobs.run_job(db, db.scans.docs[-1])
    assert used == ["cloud-token", "renewed"]


@pytest.mark.asyncio
async def test_ai_fix_clones_with_the_saved_token(monkeypatch):
    db, used = MemDB(), []
    await db.repositories.insert_one(_repo())
    await db.vulnerabilities.insert_one({"id": "v1", "repo_id": "gitlab_1"})

    async def clone(_url, token, _branch, _name):
        used.append(token)
        raise CloneError("stop here")

    monkeypatch.setattr(autofix, "clone_repository", clone)
    payload = autofix.AutofixRequest(vulnerability_id="v1")
    with pytest.raises(HTTPException):
        await autofix.create_autofix(payload, db=db, git=SavedGit(), orchestrator=SimpleNamespace())
    assert used == ["cloud-token"]


def _add(client, url):
    return client.post("/api/repositories", json={"provider": "gitlab", "repo_url": url})


def test_add_repository_without_typing_a_token(client):
    saved, db = SavedGit(), MemDB()
    client.app.dependency_overrides[deps.get_db] = lambda: db
    client.app.dependency_overrides[deps.get_git_integration] = lambda: saved
    assert _add(client, GITLAB).status_code == 200
    assert saved.added[0]["integration_name"] == "cloud"
    listed = client.get("/api/repositories").json()
    assert [r["id"] for r in listed] == ["gitlab_1"]


def test_add_repository_says_what_is_missing(client):
    resp = _add(client, GITLAB)
    assert resp.status_code == 400
    assert "No saved Git connection for gitlab.com" in resp.json()["detail"]
