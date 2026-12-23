"""Updating a repository: a new scan of the latest code, and the numbers its card then shows."""

from __future__ import annotations

import asyncio
import subprocess
import time

import pytest
from fastapi import BackgroundTasks, HTTPException

from api.routes import scan_start
from services.scan_pipeline import repo_clone
from tests.api.memdb import MemDB

REPO = {"id": "r1", "name": "demo", "url": "https://github.com/a/b", "branch": "main"}


def _scan(started_at, status, count):
    return {"repo_id": "r1", "started_at": started_at, "status": status, "vulnerabilities_count": count}


@pytest.mark.parametrize(("latest", "shown"), [("completed", 7), ("partial", 7), ("failed", 3)])
def test_card_shows_the_latest_finished_scan(client, fake_db, latest, shown):
    fake_db.repositories.insert(dict(REPO))
    fake_db.scans.insert(_scan("2026-01-01", "completed", 3), _scan("2026-02-01", latest, 7))
    assert client.get("/api/repositories").json()[0]["vulnerabilities_count"] == shown


@pytest.mark.asyncio
async def test_each_scan_gets_its_own_folder(monkeypatch):
    db = MemDB()
    await db.repositories.insert_one(dict(REPO))
    folders = []

    async def clone(url, token, branch, name):
        folders.append(name)

    monkeypatch.setattr(scan_start, "clone_repository", clone)
    for _ in range(2):
        with pytest.raises(HTTPException, match="Git token"):
            await scan_start.start_scan("r1", BackgroundTasks(), db=db)
    assert len(set(folders)) == 2 and all(name.startswith("r1-") for name in folders)


@pytest.mark.asyncio
async def test_cloning_does_not_block_other_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path))

    def slow_git(cmd, **_):
        time.sleep(0.3)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(repo_clone.subprocess, "run", slow_git)
    clone = asyncio.create_task(repo_clone.clone_repository(REPO["url"], None, "main", "r1"))
    await asyncio.sleep(0.05)
    assert not clone.done()
    assert await clone
