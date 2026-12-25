"""Horusec and njsscan on repositories with thousands of files, and ESLint's noisiest rule."""

from __future__ import annotations

import json
import os
import subprocess

import pytest

from engines.triage.evidence_gate import review_reason
from scanners import horusec_scanner, njsscan_engine, njsscan_scanner
from services.scan_pipeline.spec import DEFAULT_TIMEOUT_S
from services.scan_state import derive_terminal_status
from utils import scanner_proc


@pytest.fixture
def repo(tmp_path):
    for name in ("a.js", "src/b.js", "src/c.js", "node_modules/x.js", ".git/y.js", ".horusec/z.js"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    (tmp_path / "font.js").write_text("x" * (horusec_scanner._MAX_FILE_BYTES + 1))
    (tmp_path / "link.js").symlink_to("/etc/hosts")
    return tmp_path


def _horusec(monkeypatch, *, crash=""):
    batches = []

    def run(cmd, **_):
        if crash:
            return subprocess.CompletedProcess(cmd, 1, "", crash)
        project = cmd[cmd.index("-p") + 1]
        files = sorted(
            os.path.relpath(os.path.join(r, f), project) for r, _, fs in os.walk(project) for f in fs
        )
        batches.append((project, files))
        found = [
            {"vulnerabilities": {"file": f, "line": "1", "severity": "HIGH", "details": "d"}} for f in files
        ]
        with open(cmd[cmd.index("-O") + 1], "w") as out:
            json.dump({"analysisVulnerabilities": found}, out)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(horusec_scanner, "_is_horusec_installed", lambda: True)
    monkeypatch.setattr(scanner_proc, "run", run)
    return batches


@pytest.mark.asyncio
async def test_horusec_gets_small_batches_outside_the_checkout(repo, monkeypatch):
    monkeypatch.setattr(horusec_scanner, "_BATCH_FILES", 2)
    batches = _horusec(monkeypatch)
    found = await horusec_scanner.scan(str(repo))
    assert [files for _, files in batches] == [["a.js", "src/b.js"], ["src/c.js"]]
    assert all(not project.startswith(str(repo)) and not os.path.exists(project) for project, _ in batches)
    assert [f["file_path"] for f in found] == ["a.js", "src/b.js", "src/c.js"]


@pytest.mark.asyncio
async def test_a_horusec_crash_makes_the_scan_partial(repo, monkeypatch):
    log = 'time="x" level=warning msg="{HORUSEC_CLI} Config file not found"\nruntime: failed to create new OS thread\n'
    _horusec(monkeypatch, crash=log)
    with pytest.raises(RuntimeError, match="failed to create new OS thread") as error:
        await horusec_scanner.scan(str(repo))
    # "Config file not found" used to be read as "Horusec is not installed".
    details = {
        "horusec": {"status": "failed", "error_message": str(error.value)},
        "semgrep": {"status": "success", "error_message": None},
    }
    state, reasons = derive_terminal_status(details)
    assert state.value == "partial" and reasons[0]["scanner"] == "horusec"


INFO = {
    "rules": "/rules",
    "good": ["helmet_header_nosniff"],
    "templates": [".html"],
    "standards": {"cwe": {"cwe-78": "CWE-78: OS Command Injection"}, "owasp-web": {"a1": "A1: Injection"}},
}


def _result(path, rule="os_exec"):
    extra = {
        "message": "m",
        "severity": "ERROR",
        "lines": "requires login",
        "metadata": {"cwe": "cwe-78", "owasp-web": "a1"},
    }
    return {"check_id": rule, "path": path, "start": {"line": 2}, "end": {"line": 2}, "extra": extra}


@pytest.fixture
def njsscan(repo, monkeypatch):
    (repo / "a.js").write_text("one\nexec(cmd)\n")
    (repo / "views").mkdir()
    (repo / "views" / "p.html").write_text("<p>")
    commands = []

    def install(*, semgrep_rc=0, semgrep_out=None):
        found = [_result(str(repo / "a.js")), _result(str(repo / "a.js"), "helmet_header_nosniff")]

        def run(cmd, **_):
            commands.append(cmd)
            if cmd[0] == "semgrep":
                out = json.dumps({"results": found, "errors": []}) if semgrep_out is None else semgrep_out
                return subprocess.CompletedProcess(cmd, semgrep_rc, out, "boom")
            match = {"file_path": f"{cmd[2]}/views/p.html", "match_lines": [1, 1], "match_string": "<p>"}
            template = {
                "files": [match],
                "metadata": {"severity": "WARNING", "description": "d", "cwe": "cwe-79"},
            }
            return subprocess.CompletedProcess(cmd, 1, json.dumps({"templates": {"xss": template}}), "")

        monkeypatch.setattr(njsscan_scanner, "_is_njsscan_installed", lambda: True)
        monkeypatch.setattr(njsscan_scanner.shutil, "which", lambda _: "njsscan")
        monkeypatch.setattr("services.scan_pipeline.core_runners.resolve_semgrep", lambda: "semgrep")
        monkeypatch.setattr(njsscan_engine, "about", lambda _: INFO)
        monkeypatch.setattr(scanner_proc, "run", run)
        return commands

    return install


@pytest.mark.asyncio
async def test_njsscan_gives_semgrep_the_folder_not_every_file(repo, njsscan):
    commands = njsscan()
    found = await njsscan_scanner.scan(str(repo))
    semgrep = next(c for c in commands if c[0] == "semgrep")
    assert semgrep[semgrep.index("--config") + 1] == "/rules"
    assert semgrep[-1] == str(repo) and not [a for a in semgrep if a.startswith(f"{repo}/")]
    # The rule that reports a *present* protection is not a finding.
    assert [(f["rule_id"], f["line_start"]) for f in found] == [("os_exec", 2), ("xss", 1)]
    assert (found[0]["cwe"], found[0]["severity"], found[0]["code_snippet"]) == (
        "CWE-78",
        "high",
        "exec(cmd)",
    )
    assert found[1]["file_path"] == "views/p.html"


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", [{"semgrep_rc": 2}, {"semgrep_out": "Traceback"}])
async def test_njsscan_failure_is_not_a_clean_result(repo, njsscan, outcome):
    njsscan(**outcome)
    with pytest.raises(RuntimeError, match="njsscan rules failed"):
        await njsscan_scanner.scan(str(repo))


def test_njsscan_reports_its_own_timeout():
    assert njsscan_scanner.TIMEOUT_S + njsscan_scanner.TEMPLATE_TIMEOUT_S < DEFAULT_TIMEOUT_S


def test_object_injection_needs_review_but_other_eslint_rules_do_not():
    finding = {"detected_by": "ESLint", "file_path": "a.js", "line_start": 7}
    assert "obj[key]" in review_reason({**finding, "category": "eslint-security/detect-object-injection"})
    assert review_reason({**finding, "category": "eslint-security/detect-child-process"}) == review_reason(
        {**finding, "category": "eslint-no-eval"}
    )
    confirmed = {
        **finding,
        "category": "eslint-security/detect-object-injection",
        "triage_status": "confirmed",
    }
    assert review_reason(confirmed) is None
