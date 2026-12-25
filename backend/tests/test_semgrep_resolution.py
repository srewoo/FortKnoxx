"""Tests for services.scan_pipeline.core_runners.resolve_semgrep().

Guards the fix for a real outage: a broken global Semgrep (mismatched
opentelemetry -> `_create_exp_backoff_generator` ImportError on `--version`)
was shadowing the working venv binary on PATH and silently killing every
SAST scan. The resolver must skip a binary that fails `--version` and prefer
one that runs.
"""

from __future__ import annotations

import subprocess

import pytest

from services.scan_pipeline import core_runners
from utils import scanner_proc


@pytest.fixture(autouse=True)
def _clear_cache():
    # _resolve_semgrep is lru_cached — reset between tests.
    core_runners.resolve_semgrep.cache_clear()
    yield
    core_runners.resolve_semgrep.cache_clear()


def _fake_run(ok_paths):
    """A subprocess.run stub: rc 0 for paths in ok_paths, else rc 1."""
    def runner(cmd, *args, **kwargs):
        path = cmd[0]
        rc = 0 if path in ok_paths else 1
        return subprocess.CompletedProcess(cmd, rc, stdout="1.66.0" if rc == 0 else "", stderr="")
    return runner


def test_skips_broken_binary_and_picks_working(monkeypatch, tmp_path):
    broken = tmp_path / "broken-semgrep"
    working = tmp_path / "good-pysemgrep"
    broken.write_text("#!/bin/sh\nexit 1\n")
    working.write_text("#!/bin/sh\necho 1.66.0\n")

    # venv candidate (sys.executable dir) -> the working pysemgrep.
    monkeypatch.setattr(core_runners.sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(core_runners.os.path, "exists", lambda p: p in {str(broken), str(working)})
    # PATH lookup returns the broken one first.
    monkeypatch.setattr(core_runners.shutil, "which", lambda name: str(broken))

    # pysemgrep next to sys.executable == working
    def fake_join(a, b):
        return str(working) if b == "pysemgrep" else str(tmp_path / b)
    monkeypatch.setattr(core_runners.os.path, "join", fake_join)

    monkeypatch.setattr(scanner_proc, "run", _fake_run({str(working)}))

    assert core_runners.resolve_semgrep() == str(working)


def test_returns_none_when_nothing_runs(monkeypatch):
    monkeypatch.setattr(core_runners.os.path, "exists", lambda p: False)
    monkeypatch.setattr(core_runners.shutil, "which", lambda name: None)
    assert core_runners.resolve_semgrep() is None


def test_real_environment_has_working_semgrep():
    """Integration smoke: in THIS repo's venv a runnable Semgrep resolves.

    Skips rather than fails if the dev box genuinely has no Semgrep, so CI on
    a minimal image stays green.
    """
    resolved = core_runners.resolve_semgrep()
    if resolved is None:
        pytest.skip("no runnable semgrep in this environment")
    probe = subprocess.run([resolved, "--version"], capture_output=True, text=True, timeout=30)
    assert probe.returncode == 0
