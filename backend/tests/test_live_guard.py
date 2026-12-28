"""A test cannot send a live-testing tool at another machine.

The program started here is a harmless stand-in that carries the tool's name, so
that a broken guard sends nothing anywhere.
"""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

import pytest

from utils import live_guard, scanner_proc
from utils.live_guard import LiveTargetRefused

_PUBLIC = "https://scan.example.test/"


@pytest.fixture()
def nuclei(tmp_path: Path) -> str:
    tool = tmp_path / "nuclei"
    tool.write_text(f"#!/bin/sh\ntouch {tmp_path / 'started'}\n")
    tool.chmod(0o755)
    return str(tool)


def test_the_launcher_refuses_a_public_target_and_names_the_test(nuclei: str, tmp_path: Path) -> None:
    with pytest.raises(LiveTargetRefused, match="test_the_launcher_refuses_a_public_target"):
        scanner_proc.run([nuclei, "-target", _PUBLIC], needs_network=True)
    with pytest.raises(LiveTargetRefused):
        asyncio.run(
            scanner_proc.create_subprocess_exec(nuclei, "-u", "scan.example.test", needs_network=True)
        )
    assert not (tmp_path / "started").exists()


def test_starting_past_the_launcher_is_refused_too(nuclei: str, tmp_path: Path) -> None:
    with pytest.raises(LiveTargetRefused):
        subprocess.run([nuclei, "-target", _PUBLIC], check=False)
    with pytest.raises(LiveTargetRefused):
        asyncio.run(asyncio.create_subprocess_exec(nuclei, "-target", _PUBLIC))
    assert not (tmp_path / "started").exists()


@pytest.mark.usefixtures("stand_in_tools")
def test_a_loopback_target_still_starts(nuclei: str, tmp_path: Path) -> None:
    scanner_proc.run([nuclei, "-target", "http://127.0.0.1:9/"], needs_network=True)
    assert (tmp_path / "started").exists()


@pytest.mark.live_target
def test_the_marker_opts_in(nuclei: str, tmp_path: Path) -> None:
    subprocess.run([nuclei, "-target", _PUBLIC], check=True)  # the stand-in sends nothing
    assert (tmp_path / "started").exists()


@pytest.mark.parametrize(
    "command",
    [
        ["nuclei", "-target", _PUBLIC],
        ["nuclei", "-u", "10.0.0.5"],
        ["nuclei", "-u", "http://127.0.0.1/", "-u", _PUBLIC],
        ["nuclei", "-u", "http://127.0.0.1.example.test/"],
        ["st", "run", "spec.json", "--url", _PUBLIC],
        ["python3", "-m", "schemathesis", "run", _PUBLIC],
        ["zap.sh", "-cmd", "-quickurl", _PUBLIC],
        ["docker", "run", "--rm", "ghcr.io/zaproxy/zaproxy", "zap-baseline.py", "-t", _PUBLIC],
        ["bwrap", "--unshare-pid", "--", "/usr/bin/nuclei", "-u", _PUBLIC],
        ["garak", "--model_type", "openai"],
        ["prowler", "aws"],
        ["kube-hunter", "--remote", "10.1.2.3"],
        ["promptfoo", "eval", "-c", "config.yaml"],
        f"nuclei -target {_PUBLIC}",
        ["docker", "run", "--rm", "projectdiscovery/nuclei:latest", "-u", _PUBLIC],
        ["docker", "run", "schemathesis/schemathesis:stable", "run", f"{_PUBLIC}openapi.json"],
        ["podman", "run", "docker.io/projectdiscovery/nuclei@sha256:0f", "-u", _PUBLIC],
        ["docker", "exec", "box", "/usr/local/bin/nuclei", "-u", _PUBLIC],
        ["npx", "promptfoo", "eval"],
        ["npx", "-y", "promptfoo@0.100.0", "eval"],
        ["sh", "-c", f"nuclei -u {_PUBLIC}"],
        ["bash", "-lc", "cd /tmp && exec nuclei -u scan.example.test"],
        ["timeout", "10", "nuclei", "-u", _PUBLIC],
        ["env", "A=1", "nice", "-n", "5", "nuclei", "-u", _PUBLIC],
        ["nuclei", "-u=scan.example.test", "-t", "/tmp"],
        ["nuclei", "-u=scan.example.test", "-proxy", "http://127.0.0.1:8080"],
        ["nuclei", "-l", "/does/not/exist", "-proxy", "http://127.0.0.1:8080"],
        ["nuclei", "-t", "/tmp", "-tags", "cve"],
        ["nuclei", "-u", "http://127.0.0.1/", "-proxy=http://proxy.example.test:80"],
        ["nuclei", "-u", _PUBLIC, "-tags", "version"],
        ["nuclei", "-tags", "version"],
        ["sh", "-c", f"T=1 nuclei -u {_PUBLIC}"],
        ["sh", "-c", f"cd /tmp && A=1 B='x y' nuclei -u {_PUBLIC}"],
        ["docker", "create", "projectdiscovery/nuclei", "-u", _PUBLIC],
        ["docker-compose", "run", "nuclei", "-u", _PUBLIC],
        ["kubectl", "run", "x", "--image=projectdiscovery/nuclei", "--", "-u", _PUBLIC],
        ["kubectl", "run", "x", "--image=nuclei:latest", "--", "-u", _PUBLIC],
        ["python3", "-m", "schemathesis.cli", "run", f"{_PUBLIC}openapi.json"],
        ["npx", "--package=promptfoo", "-c", "promptfoo eval"],
        ["npx", "-p", "promptfoo", "--call", "promptfoo eval"],
    ],
)
def test_refused(command: list[str] | str) -> None:
    with pytest.raises(LiveTargetRefused):
        live_guard.check(command)


@pytest.mark.parametrize(
    "command",
    [
        ["nuclei", "-version"],
        ["nuclei", "-target", "http://localhost:8080", "-jsonl"],
        ["st", "run", "spec.json", "--url", "http://[::1]:9/"],
        ["semgrep", "--config", _PUBLIC],
        ["git", "fetch", _PUBLIC],
        ["docker", "run", "trivy", "image", "x"],
        ["docker", "run", "projectdiscovery/nuclei:latest", "-u", "http://127.0.0.1:9/"],
        ["docker", "pull", "projectdiscovery/nuclei:latest"],
        ["python3", "-m", "schemathesis", "--version"],
        ["zap.sh", "-cmd", "-version"],
        ["npx", "eslint", "."],
        ["timeout", "10", "semgrep", "--config", _PUBLIC],
        ["sh", "-c", "echo nuclei-templates"],
        ["nuclei", "-target=http://[::1]:9/"],
        ["sh", "-c", "T=1 nuclei -u http://127.0.0.1:9/"],
        ["docker-compose", "run", "nuclei", "-u", "http://127.0.0.1:9/"],
        ["kubectl", "get", "pods", "nuclei"],
        ["python3", "-m", "pytest.something", "tests"],
        ["npx", "-c", "eslint ."],
    ],
)
def test_allowed(command: list[str]) -> None:
    live_guard.check(command)


def test_targets_inside_a_file_are_read(tmp_path: Path) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("http://127.0.0.1/\nscan.example.test\n")
    plan = tmp_path / "plan.yaml"
    plan.write_text(f"env:\n  contexts:\n    - urls: ['{_PUBLIC}']\n")
    for command in (["nuclei", "-l", str(targets)], ["zap.sh", "-cmd", "-autorun", str(plan)]):
        with pytest.raises(LiveTargetRefused):
            live_guard.check(command)


def test_nothing_is_refused_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(live_guard.SWITCH)
    live_guard.check(["nuclei", "-target", _PUBLIC])
