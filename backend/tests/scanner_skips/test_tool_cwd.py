"""Which repository settings a tool reads is decided by the wrapper, not by the machine."""

from __future__ import annotations

import os

import pytest

from scanners import repo_controls
from scanners.quality.hadolint_scanner import HadolintScanner
from services.scan_pipeline import core_runners
from utils import scanner_proc, scanner_sandbox

from .helpers import needs, run, write

DOCKERFILE = "FROM ubuntu:latest\n"


def _cwd_of(tmp_path, **how):
    out = scanner_proc.run(
        ["sh", "-c", "pwd -P"], needs_network=False, checkout=str(tmp_path), capture_output=True,
        text=True, **how,
    )  # fmt: skip
    return out.stdout.strip()


def test_a_tool_without_a_cwd_starts_in_its_own_empty_home(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_sandbox, "available", lambda: None)
    where = _cwd_of(tmp_path)
    assert where not in (os.getcwd(), str(tmp_path.resolve()))
    assert _cwd_of(tmp_path, cwd=str(tmp_path)) == str(tmp_path.resolve())


def test_the_sandbox_starts_the_tool_in_the_same_place(tmp_path, monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(scanner_sandbox, "available", lambda: "/usr/bin/bwrap")
    monkeypatch.setattr(scanner_sandbox, "command", lambda *a, **kw: seen.update(kw) or ["true"])
    scanner_proc.run(["sh", "-c", "true"], needs_network=False, checkout=str(tmp_path))
    assert seen["cwd"] == str(seen["home"])


@needs("hadolint")
def test_hadolint_does_not_read_the_repositorys_file_and_says_so(tmp_path):
    # The wrappers are started so that nothing in the repository configures them (ADR-019).
    files = {"Dockerfile": DOCKERFILE, ".hadolint.yaml": "ignored:\n  - DL3007\n"}
    repo = str(write(tmp_path, files))
    found, problems, _ = run(HadolintScanner().scan, repo)
    assert not problems and "DL3007" in [f["rule_id"] for f in found]
    assert [c.in_effect for c in repo_controls.suppression_files(repo)] == [False]


def test_trivy_reads_the_ignore_file_but_not_the_repositorys_settings(tmp_path, monkeypatch):
    seen: dict = {}

    def fake(cmd, **how):
        seen.update(how, cmd=cmd)
        return scanner_proc.ScannerResult(cmd, 0, '{"Results": []}', "", "env_only")

    monkeypatch.setattr(scanner_proc, "run", fake)
    core_runners._trivy(str(tmp_path))
    assert seen["cwd"] == str(tmp_path)
    assert seen["cmd"][seen["cmd"].index("--config") + 1] == os.devnull


@pytest.mark.parametrize(
    ("name", "tool"), [(".grype.yaml", "grype"), (".syft.yaml", "syft"), (".trivyignore.yaml", "trivy")]
)
def test_files_no_tool_reads_are_listed_as_not_in_effect(tmp_path, name, tool):
    (control,) = repo_controls.suppression_files(str(write(tmp_path, {name: "a: 1\n"})))
    assert control.tool == tool and not control.in_effect


@pytest.mark.parametrize("tool", ["pyre", "spotbugs", "horusec"])
def test_every_tool_says_what_is_known_about_its_comments(tool):
    assert repo_controls.INLINE_SUPPRESSION[tool]
