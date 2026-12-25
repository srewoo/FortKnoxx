"""Updating a repository: a new scan of the latest code, and the numbers its card then shows."""

from __future__ import annotations

import asyncio
import subprocess
import time

import pytest

from services.scan_pipeline import repo_clone

REPO = {"id": "r1", "name": "demo", "url": "https://github.com/a/b", "branch": "main"}


def _scan(started_at, status, count):
    return {"repo_id": "r1", "started_at": started_at, "status": status, "vulnerabilities_count": count}


@pytest.mark.parametrize(("latest", "shown"), [("completed", 7), ("partial", 7), ("failed", 3)])
def test_card_shows_the_latest_finished_scan(client, fake_db, latest, shown):
    fake_db.repositories.insert(dict(REPO))
    fake_db.scans.insert(_scan("2026-01-01", "completed", 3), _scan("2026-02-01", latest, 7))
    assert client.get("/api/repositories").json()[0]["vulnerabilities_count"] == shown


@pytest.mark.asyncio
async def test_cloning_does_not_block_other_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path))

    def slow_git(cmd, **_):
        time.sleep(0.3)
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(repo_clone.scanner_proc, "run", slow_git)
    clone = asyncio.create_task(repo_clone.clone_repository(REPO["url"], None, "main", "r1"))
    await asyncio.sleep(0.05)
    assert not clone.done()
    assert await clone
