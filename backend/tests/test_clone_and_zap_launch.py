"""The download of the code and the local ZAP run start through the launcher (ADR-019)."""

from __future__ import annotations

import asyncio
import os
import stat
import subprocess

import pytest

from scanners.zap import runtime
from services.scan_pipeline import repo_clone
from utils import scanner_proc
from utils.scanner_lifecycle import scanner_scope

pytestmark = [pytest.mark.anyio, pytest.mark.usefixtures("remote_on_disk")]


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _origin(tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir()
    who = ["-c", "user.email=t@example.test", "-c", "user.name=t"]
    for args in (["init", "-q", "-b", "main"], ["commit", "-q", "--allow-empty", "-m", "one"]):
        subprocess.run(["git", *who, *args], cwd=origin, check=True, capture_output=True)
    return origin


async def test_git_is_started_by_the_launcher_with_a_home_of_its_own(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "work"))
    seen = []
    real = scanner_proc.run

    def run(cmd, **kwargs):
        seen.append((list(cmd)[:2], kwargs))
        return real(cmd, **kwargs)

    monkeypatch.setattr(scanner_proc, "run", run)
    path = await repo_clone.clone_repository(f"file://{_origin(tmp_path)}", None, "main", "repo-1")
    assert [cmd for cmd, _ in seen] == [["git", "init"], ["git", "fetch"], ["git", "checkout"]]
    fetch = seen[1][1]
    assert fetch["needs_network"] and fetch["checkout"] == path and fetch["repo_writable"]
    assert not seen[0][1]["needs_network"] and not seen[2][1]["needs_network"]


async def test_the_users_git_settings_do_not_reach_the_download(tmp_path, monkeypatch):
    """A ``~/.gitconfig`` on the worker (a credential helper, a URL rewrite) is not the scan's business."""
    origin = _origin(tmp_path)  # made before HOME changes: this test's own git must not read the file
    home = tmp_path / "home"
    home.mkdir()
    marker = tmp_path / "ran"
    (home / ".gitconfig").write_text(f'[core]\n\tfsmonitor = "touch {marker}; false"\n')
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "work"))
    await repo_clone.clone_repository(f"file://{origin}", None, "main", "repo-2")
    assert not marker.exists()


async def test_a_stopped_scan_ends_the_download_as_a_clone_error(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "work"))
    async with scanner_scope("scan-stopped") as scope:
        scope.stop()
        with pytest.raises(repo_clone.CloneError, match="stopped"):
            await repo_clone.clone_repository(f"file://{_origin(tmp_path)}", None, "main", "repo-3")


def _script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


async def test_the_local_zap_run_gets_no_server_secrets_and_a_group_of_its_own(tmp_path, monkeypatch):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "k" * 40)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "s" * 40)
    tool = _script(tmp_path, "docker", 'env; echo "pgid=$(ps -o pgid= -p $$ | tr -d " ")"')
    ran = await runtime.run_locally([tool, "info"], "fkx-zap-t", 20, asyncio.Event())
    assert ran.returncode == 0
    assert "ENCRYPTION_MASTER_KEY" not in ran.output and "AWS_SECRET_ACCESS_KEY" not in ran.output
    assert f"HOME={os.environ['HOME']}" in ran.output  # the Docker CLI finds its context there
    assert f"pgid={os.getpgid(0)}" not in ran.output


async def test_a_scan_that_is_stopped_also_stops_the_zap_container(tmp_path, monkeypatch):
    killed: list[str] = []

    async def docker_kill(name: str) -> bool:
        killed.append(name)
        return True

    monkeypatch.setattr(runtime, "_docker_kill", docker_kill)
    tool = _script(tmp_path, "docker", "sleep 30")
    async with scanner_scope("scan-zap") as scope:
        running = asyncio.create_task(runtime.run_locally([tool, "run"], "fkx-zap-s", 60, asyncio.Event()))
        await asyncio.sleep(0.3)
        scope.stop()
        ran = await asyncio.wait_for(running, 15)
    assert ran.stopped and not ran.stop_failed and killed == ["fkx-zap-s"]
