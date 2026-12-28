"""A real Git repository with a branch, served from disk."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests.pull_requests.test_scan import repo  # noqa: F401 - a fixture for the whole folder


class Origin:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.git("init", "-q", "-b", "main")
        # What GitHub and GitLab allow: partial clones, and fetching a commit by its id.
        self.git("config", "uploadpack.allowFilter", "true")
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")

    @property
    def url(self) -> str:
        return f"file://{self.path}"

    def git(self, *args: str) -> str:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"]
        done = subprocess.run(["git", *who, *args], cwd=self.path, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def commit(self, **files: str | None) -> str:
        """Keyword names use ``__`` for ``/`` and ``_dot_`` for ``.``; None deletes."""
        for name, content in files.items():
            target = self.path / name.replace("__", "/").replace("_dot_", ".")
            target.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                target.unlink()
            else:
                target.write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def origin(tmp_path, monkeypatch, remote_on_disk) -> Origin:
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "work"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    source = tmp_path / "origin"
    source.mkdir()
    return Origin(source)


@pytest.fixture(autouse=True)
def _no_exploit_feed(monkeypatch):
    """Risk scoring would otherwise download CISA's list of exploited flaws."""

    async def empty(*_args, **_kwargs):
        return frozenset()

    monkeypatch.setattr("services.contextual_risk.load_kev_catalog", empty)
