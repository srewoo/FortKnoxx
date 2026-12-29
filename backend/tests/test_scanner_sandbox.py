"""The bubblewrap command and the fallback without it. The last tests need Linux with bubblewrap."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from utils import scanner_proc, scanner_sandbox
from utils.scanner_sandbox import Mounts, SandboxError

BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture
def places(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "worker"))
    monkeypatch.setenv("FORTKNOXX_STATE_DIR", str(tmp_path / "state"))
    made = {name: tmp_path / name for name in ("worker", "state", "repo", "out", "home")}
    for path in made.values():
        path.mkdir()
    return {name: str(path) for name, path in made.items()}


def _command(places, mounts=None, *, needs_network=False, path="/usr/bin", tool="x", env=None):
    mounts = mounts or Mounts(checkout=places["repo"], writable=(places["out"],))
    return scanner_sandbox.command(
        "bwrap", ["/usr/bin/true", "-x"], tool=tool, env={"PATH": path, **(env or {})},
        home=Path(places["home"]), mounts=mounts, cwd=None, needs_network=needs_network,
    )  # fmt: skip


def _binds(command: list[str]) -> dict[str, str]:
    return {command[i + 1]: flag for i, flag in enumerate(command) if flag.endswith(("bind", "bind-try"))}


def test_checkout_is_read_only_unless_the_tool_writes_there(places):
    binds = _binds(_command(places))
    assert binds[places["repo"]] == "--ro-bind"
    assert binds[places["out"]] == binds[places["home"]] == "--bind"
    writing = _command(places, Mounts(checkout=places["repo"], repo_writable=True))
    assert _binds(writing)[places["repo"]] == "--bind"


def test_private_tmp_comes_before_what_must_show_through_it(places):
    command = _command(places)
    assert command.index("--tmpfs") < command.index(places["repo"])
    assert command[-3:] == ["--", "/usr/bin/true", "-x"]
    assert {"--unshare-pid", "--die-with-parent", "--new-session"} <= set(command)


def _venv(tmp_path: Path) -> Path:
    """Laid out like the image's Python environments: ``lib64`` is a link to ``lib``."""
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "lib").mkdir()
    (venv / "lib64").symlink_to("lib")
    return venv


def test_what_a_mounted_folder_already_shows_is_not_mounted_again(places, tmp_path, monkeypatch):
    """bubblewrap refuses to mount onto a symbolic link, and then no scanner starts."""
    venv = _venv(tmp_path)
    monkeypatch.setattr(scanner_sandbox.sys, "prefix", str(venv))
    binds = _binds(_command(places, path=f"{venv}/bin:/usr/bin"))
    assert str(venv) in binds
    assert not {f"{venv}/bin", f"{venv}/lib", f"{venv}/lib64"} & set(binds)


def test_a_link_out_of_the_mounted_folders_has_its_target_mounted(places, tmp_path, monkeypatch):
    venv, elsewhere = _venv(tmp_path), tmp_path / "elsewhere"
    elsewhere.mkdir()
    (venv / "libexec").symlink_to(elsewhere)
    monkeypatch.setattr(scanner_sandbox.sys, "prefix", str(venv))
    binds = _binds(_command(places, path=f"{venv}/bin"))
    assert str(elsewhere.resolve()) in binds and f"{venv}/libexec" not in binds


def test_no_network_unless_the_caller_needs_it(places):
    assert "--unshare-net" in _command(places)
    assert "--unshare-net" not in _command(places, needs_network=True)


def test_home_state_and_env_files_are_never_mounted(places):
    """Also not through PATH, which often names a directory inside HOME or the application."""
    worker = Path(places["worker"])
    (worker / "bin").mkdir()
    path = f"/:{worker}:{places['state']}:{BACKEND}:{BACKEND.parent}:{worker}/bin"
    binds = _binds(_command(places, path=path))
    hidden = ["/", places["worker"], places["state"], str(BACKEND), str(BACKEND.parent), "/etc"]
    assert not set(hidden) & set(binds)
    assert binds[f"{worker}/bin"] == "--ro-bind-try"


@pytest.mark.parametrize("field", ["checkout", "writable", "readable"])
def test_a_caller_cannot_mount_the_servers_own_files(places, field):
    value = places["state"] if field == "checkout" else (places["worker"],)
    with pytest.raises(SandboxError):
        _command(places, Mounts(**{field: value}))


def test_a_checkout_inside_the_state_directory_is_still_fine(places):
    inside = Path(places["state"]) / "work" / "repo"
    inside.mkdir(parents=True)
    assert _binds(_command(places, Mounts(checkout=str(inside))))[str(inside)] == "--ro-bind"


def test_only_a_tools_own_cache_is_reachable(places):
    env = {"TRIVY_CACHE_DIR": "/srv/trivy", "GRYPE_DB_CACHE_DIR": "/srv/grype"}
    binds = _binds(_command(places, tool="trivy", env=env))
    assert binds["/srv/trivy"] == "--bind" and "/srv/grype" not in binds


def _writable(command: list[str]) -> set[str]:
    return {path for path, flag in _binds(command).items() if flag == "--bind"}


def _go_env(places, gopath):
    return {"GOPATH": gopath, "GOMODCACHE": f"{gopath}/pkg/mod", "GOCACHE": f"{places['worker']}/gocache"}


@pytest.mark.parametrize("where", ["go", ""])
def test_go_tools_get_their_caches_and_never_the_whole_gopath(places, where):
    """GOPATH/bin is often on the worker's PATH: a sandboxed tool must not be able to write there."""
    gopath = str(Path(places["worker"]) / where)
    command = _command(places, tool="gosec", env=_go_env(places, gopath))
    assert {f"{gopath}/pkg/mod", f"{places['worker']}/gocache"} <= _writable(command)
    assert gopath not in _binds(command) and places["worker"] not in _binds(command)
    inside = command[command.index("GOPATH") + 1]
    assert command[command.index("GOPATH") - 1] == "--setenv" and inside.startswith(places["home"])


def test_npm_gets_its_download_cache_not_the_programs_npx_keeps(places):
    cache = f"{places['worker']}/.npm"
    command = _command(places, tool="npm", env={"NPM_CONFIG_CACHE": cache})
    assert f"{cache}/_cacache" in _writable(command) and cache not in _binds(command)


@pytest.mark.parametrize("name", ["NPM_CONFIG_GLOBALCONFIG", "npm_config_userconfig"])
def test_only_npm_reads_the_npm_settings_the_operator_names(places, tmp_path, name):
    """They can hold a registry login. Hidden from npm, it would use the public registry instead."""
    settings = tmp_path / "npmrc"
    settings.write_text("registry=https://registry.example.test/\n")
    env = {name: str(settings), "NPM_CONFIG_CACHE": f"{places['worker']}/.npm"}
    command = _command(places, tool="npm", env=env)
    assert _binds(command)[str(settings)] == "--ro-bind"
    assert command.index("--tmpfs") < command.index(str(settings))
    assert str(settings) not in _binds(_command(places, tool="gitleaks", env=env))


@pytest.mark.parametrize("target", ["state", "worker"])
def test_a_cache_setting_cannot_mount_the_servers_own_files(places, target):
    with pytest.raises(SandboxError):
        _command(places, tool="trivy", env={"TRIVY_CACHE_DIR": places[target]})


def test_a_home_link_cannot_lead_to_the_servers_own_files(places):
    (Path(places["home"]) / ".kubescape").symlink_to(places["state"])
    with pytest.raises(SandboxError):
        _command(places, tool="kubescape")


def test_a_cache_holding_programs_from_path_is_refused(places):
    cache = Path(places["worker"]) / "tools"
    with pytest.raises(SandboxError):
        _command(places, tool="trivy", env={"TRIVY_CACHE_DIR": str(cache)}, path=f"{cache}/bin")


@pytest.mark.parametrize("holds_programs", [True, False])
def test_a_home_link_holding_programs_from_path_is_refused(places, holds_programs):
    shared = Path(places["worker"]) / ".codeql"
    shared.mkdir()
    (Path(places["home"]) / ".codeql").symlink_to(shared)
    path = f"{shared}/codeql" if holds_programs else "/usr/bin"
    if holds_programs:
        with pytest.raises(SandboxError):
            _command(places, tool="codeql", path=path)
    else:
        assert str(shared.resolve()) in _writable(_command(places, tool="codeql", path=path))


def test_templates_the_worker_account_owns_are_read_only(places, monkeypatch, tmp_path):
    monkeypatch.setenv("FORTKNOXX_SCANNER_CACHE_DIR", str(tmp_path / "cache"))
    own = {
        "NUCLEI_TEMPLATES_DIR": f"{places['worker']}/nuclei-templates",
        "NUCLEI_CONFIG_DIR": f"{tmp_path}/cache/c",
    }
    binds = _binds(_command(places, tool="nuclei", env=own))
    assert binds[own["NUCLEI_TEMPLATES_DIR"]] == "--ro-bind" and binds[own["NUCLEI_CONFIG_DIR"]] == "--bind"


def test_auto_without_bubblewrap_falls_back_and_says_so_once(monkeypatch, caplog):
    monkeypatch.delenv("FORTKNOXX_SCANNER_SANDBOX", raising=False)
    monkeypatch.setattr(scanner_sandbox.shutil, "which", lambda name: None)
    scanner_sandbox._warn_unsandboxed.cache_clear()
    with caplog.at_level(logging.WARNING):
        assert scanner_sandbox.available() is None
        assert scanner_sandbox.available() is None
    assert len([r for r in caplog.records if "without a sandbox" in r.message]) == 1


def test_an_installed_bubblewrap_that_does_not_work_is_not_used(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_SCANNER_SANDBOX", raising=False)
    monkeypatch.setattr(scanner_sandbox.shutil, "which", lambda name: "/bin/false")
    scanner_sandbox._works.cache_clear()
    assert scanner_sandbox.available() is None


def test_requiring_the_sandbox_starts_nothing_without_it(monkeypatch, tmp_path):
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "bwrap")
    monkeypatch.setattr(scanner_sandbox, "_works", lambda bwrap: False)
    marker = tmp_path / "ran"
    with pytest.raises(SandboxError):
        scanner_proc.run(["sh", "-c", f"touch {marker}"], needs_network=False)
    assert not marker.exists()


def test_off_never_looks_and_a_typo_is_refused(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "off")
    monkeypatch.setattr(scanner_sandbox, "_works", lambda bwrap: pytest.fail("looked"))
    assert scanner_sandbox.available() is None
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "bubblewrap")
    with pytest.raises(SandboxError):
        scanner_sandbox.available()


def test_a_wrapped_launch_reports_sandbox(monkeypatch, tmp_path):
    """With a stand-in that runs what follows ``--``: the wiring, not the isolation."""
    stub = tmp_path / "bwrap"
    stub.write_text('#!/bin/sh\nwhile [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n')
    stub.chmod(0o755)
    monkeypatch.setattr(scanner_sandbox, "available", lambda: str(stub))
    result = scanner_proc.run(["sh", "-c", "echo in"], needs_network=False, capture_output=True, text=True)
    assert (result.stdout, result.isolation) == ("in\n", scanner_proc.SANDBOX)
    stub.write_text("#!/bin/sh\necho 'bwrap: Can not mount' >&2\nexit 1\n")
    with pytest.raises(SandboxError):
        scanner_proc.run(["sh", "-c", "echo in"], needs_network=False, capture_output=True, text=True)


def _real_bwrap() -> str | None:
    found = shutil.which("bwrap")
    return found if found and scanner_sandbox._works(found) else None


linux_only = pytest.mark.skipif(_real_bwrap() is None, reason="needs Linux with a working bubblewrap")


@linux_only
def test_inside_the_sandbox_only_the_checkout_is_visible(places, tmp_path):
    secret = Path(places["state"]) / "token"
    secret.write_text("s3cret")
    (Path(places["repo"]) / "a.txt").write_text("code")
    script = f"cat a.txt; cat {secret}; touch new; cat /proc/{1}/environ; true"
    result = scanner_proc.run(
        ["sh", "-c", script], needs_network=False, checkout=places["repo"], cwd=places["repo"],
        capture_output=True, text=True,
    )  # fmt: skip
    assert result.isolation == scanner_proc.SANDBOX
    assert result.stdout.startswith("code") and "s3cret" not in result.stdout
    assert not (Path(places["repo"]) / "new").exists()


@linux_only
def test_a_timeout_inside_the_sandbox_leaves_nothing_running():
    """Process ids inside differ from those outside, so the child is told by its odd duration."""
    nap = f"300.{os.getpid()}"
    script = f"trap '' TERM; sleep {nap} & sleep {nap}"
    with pytest.raises(subprocess.TimeoutExpired):
        scanner_proc.run(["sh", "-c", script], needs_network=False, timeout=2, capture_output=True)
    deadline = time.monotonic() + 6
    while (left := _running(f"sleep {nap}")) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert left == []


def _running(command: str) -> list[str]:
    listed = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True, check=True).stdout
    return [line for line in listed.splitlines() if line.strip() == command]
