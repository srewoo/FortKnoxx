"""The launcher behaves like subprocess where wrappers expect it, and keeps the worker's things away."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from services.scan_state import scanner_runs_from_details
from tests.scanner_proc_helpers import HANGS, fake_tool, started, survivors
from utils import scanner_proc
from utils.scanner_home import cache_env, private_env


def _sh(script: str, **kwargs):
    return scanner_proc.run(
        ["sh", "-c", script], needs_network=False, capture_output=True, text=True, **kwargs
    )


@pytest.mark.usefixtures("stand_in_tools")
def test_a_timeout_raises_like_subprocess_and_leaves_nothing(tmp_path):
    pids = tmp_path / "pids"
    with pytest.raises(subprocess.TimeoutExpired):
        _sh(HANGS.format(pids=pids), timeout=2)
    assert survivors(started(pids)) == []


@pytest.mark.usefixtures("stand_in_tools")
def test_a_child_that_ignores_term_is_killed(tmp_path):
    pids = tmp_path / "pids"
    with pytest.raises(subprocess.TimeoutExpired):
        _sh("trap '' TERM\n" + HANGS.format(pids=pids), timeout=2)
    assert survivors(started(pids)) == []


@pytest.mark.usefixtures("stand_in_tools")
def test_what_a_finished_tool_left_behind_is_stopped(tmp_path):
    pids = tmp_path / "pids"
    result = _sh(f"sleep 300 >/dev/null 2>&1 &\necho $! > {pids}\necho done")
    assert result.stdout.strip() == "done"
    assert survivors(started(pids, count=1)) == []


@pytest.mark.usefixtures("stand_in_tools")
def test_the_callers_own_wait_for_stops_an_async_tool(tmp_path):
    pids = tmp_path / "pids"

    async def scenario():
        process = await scanner_proc.create_subprocess_exec(
            "sh", "-c", HANGS.format(pids=pids), needs_network=False
        )
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(process.communicate(), timeout=2)
        return survivors(started(pids))

    assert asyncio.run(scenario()) == []


@pytest.mark.usefixtures("stand_in_tools")
def test_results_and_errors_look_like_subprocess(tmp_path):
    result = _sh("echo out; echo err >&2; exit 3", cwd=str(tmp_path))
    assert (result.returncode, result.stdout, result.stderr) == (3, "out\n", "err\n")
    assert result.isolation in (scanner_proc.SANDBOX, scanner_proc.ENV_ONLY)
    with pytest.raises(subprocess.CalledProcessError):
        _sh("exit 1", check=True)
    with pytest.raises(FileNotFoundError):
        scanner_proc.run(["no-such-scanner-tool"], needs_network=False)


def test_each_scan_has_its_own_home_outside_the_checkout_and_removes_it():
    homes = []
    for scan in ("a", "b"):
        with scanner_proc.process_scope(scan):
            first = _sh('echo "$HOME"').stdout.strip()
            with scanner_proc.process_scope():  # one scanner step: the same scan, the same home
                assert _sh('echo "$HOME"').stdout.strip() == first
            homes.append(Path(first))
    assert homes[0] != homes[1]
    assert not any(home.exists() for home in homes)


def test_server_secrets_stay_out_and_extras_get_in(monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "s3cret")
    out = _sh("env", extra_env={"SNYK_TOKEN": "t"}).stdout
    assert "s3cret" not in out and "SNYK_TOKEN=t" in out


def test_caches_are_named_and_the_operators_choice_wins(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "worker"))
    monkeypatch.setenv("FORTKNOXX_SCANNER_CACHE_DIR", str(tmp_path / "cache"))
    for name in ("TRIVY_CACHE_DIR", "GOPATH", "CARGO_HOME"):
        monkeypatch.delenv(name, raising=False)
    assert cache_env()["TRIVY_CACHE_DIR"] == str(tmp_path / "cache" / "trivy")
    # A database this account already downloaded stays in use: offline installs have no other.
    (tmp_path / "worker" / "go").mkdir(parents=True)
    assert cache_env()["GOMODCACHE"] == str(tmp_path / "worker" / "go" / "pkg" / "mod")
    # The cargo home holds the registry login, so it is never the worker's.
    (tmp_path / "worker" / ".cargo").mkdir()
    assert cache_env()["CARGO_HOME"] == str(tmp_path / "cache" / "cargo")
    monkeypatch.setenv("TRIVY_CACHE_DIR", "/srv/trivy")
    assert cache_env()["TRIVY_CACHE_DIR"] == "/srv/trivy"


def test_a_tool_installed_with_pip_user_can_still_import(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    base = tmp_path / ".local"
    (base / "lib" / "python3.11" / "site-packages").mkdir(parents=True)
    tool = fake_tool(base / "bin", "checkov", "exit 0\n")
    env = private_env({}, tmp_path / "private", "checkov", str(tool))
    assert env["PYTHONUSERBASE"] == str(base)
    system = private_env({}, tmp_path / "private", "sh", "/bin/sh")
    assert "PYTHONUSERBASE" not in system


def test_cloud_auditors_keep_the_accounts_home_and_logins(monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "audit")
    out = _sh('echo "$HOME $AWS_PROFILE"', cloud=True)
    assert out.stdout.split() == [os.environ["HOME"], "audit"]
    assert out.isolation == scanner_proc.ENV_ONLY


def test_a_scanners_record_says_how_it_was_isolated():
    details = {
        "trivy": {"status": "success", "isolation": "env_only"},
        "api_fuzzer": {"status": "success"},  # no process: nothing to claim
    }
    runs = {run["name"]: run for run in scanner_runs_from_details(details)}
    assert runs["trivy"]["isolation"] == "env_only"
    assert "isolation" not in runs["api_fuzzer"]


def test_a_stopped_scan_cannot_start_tools_and_probes_still_work():
    with scanner_proc.process_scope("s") as scope:
        scope.stop()
        with pytest.raises(scanner_proc.ScanProcessesStopped):
            _sh("echo no")
        with scanner_proc.outside_scan():
            assert _sh("echo yes").stdout == "yes\n"


def test_the_launcher_itself_runs_on_this_platform():
    out = scanner_proc.run(
        [sys.executable, "-c", "print(1)"], needs_network=False, capture_output=True, text=True
    )
    assert out.stdout == "1\n"
