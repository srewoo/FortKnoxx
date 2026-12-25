"""Repository files that narrow a scan are listed, counted and named on the scanner run."""

from __future__ import annotations

import asyncio

from scanners import repo_controls
from services.scan_pipeline import collect
from services.scan_pipeline.spec import ScannerSpec
from services.scan_pipeline.tracking import ScanContext
from services.scan_state import scanner_runs_from_details
from utils.scanner_health import ScanExecutionReport

from .helpers import write

FILES = {
    ".semgrepignore": "# comment\nsrc/\nlib/\n",
    "api/.bandit": "[bandit]\nskips = B602,B607\n",
    ".checkov.yaml": "skip-check:\n  - CKV_DOCKER_2\n  - CKV_DOCKER_3\n  - CKV_DOCKER_7\n",
    ".trivyignore": "CVE-2019-19844\n",
    "pyproject.toml": "[tool.bandit]\n",
    "package.json": "{}",
}


def test_lists_every_control_file_with_its_entries(tmp_path):
    found = {c.path: c for c in repo_controls.suppression_files(str(write(tmp_path, FILES)))}
    assert {p: c.entries for p, c in found.items()} == {
        ".semgrepignore": 2,
        "api/.bandit": 2,
        ".checkov.yaml": 3,
        ".trivyignore": 1,
    }
    # Bandit and Checkov are started so that the repository cannot configure them (ADR-019).
    assert {name for name in found if found[name].in_effect} == {".semgrepignore", ".trivyignore"}


def test_build_files_are_never_listed():
    patterns = {p for globs in repo_controls.SUPPRESSION_FILES.values() for p in globs}
    assert not [
        p for p in patterns if p.split("/")[-1] in ("pyproject.toml", "setup.cfg", "package.json", "tox.ini")
    ]


def test_a_link_is_listed_but_not_followed(tmp_path):
    (tmp_path / ".gitleaksignore").symlink_to("/etc/hosts")
    (control,) = repo_controls.suppression_files(str(tmp_path))
    assert control.path == ".gitleaksignore" and control.entries is None


def test_dependency_folders_are_not_searched(tmp_path):
    write(tmp_path, {"node_modules/x/.semgrepignore": "a\n"})
    assert repo_controls.suppression_files(str(tmp_path)) == []


def test_the_scanner_run_names_the_ignore_files_in_effect(tmp_path):
    repo = write(tmp_path, FILES)
    report = ScanExecutionReport(scan_id="s")

    async def nothing(_ctx):
        return []

    ctx = ScanContext("r", "s", str(repo), object(), None, None, report)
    asyncio.run(collect.run_spec(ScannerSpec("semgrep", None, nothing), ctx))
    (run_record,) = scanner_runs_from_details(report.scanner_details)
    assert run_record["status"] == "completed"
    assert run_record["warnings"] == [
        "The repository's .semgrepignore (2 entries) narrowed what semgrep reports."
    ]


def test_a_nested_semgrepignore_alone_is_not_in_effect(tmp_path):
    (control,) = repo_controls.suppression_files(str(write(tmp_path, {"api/.semgrepignore": "a.py\n"})))
    assert not control.in_effect
