"""Semgrep skips tests/, vendor/ and more by itself; a pull request must not be able to put code there."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from services.pull_requests.mutes import scan_every_folder
from services.release_gate import evaluate_gate
from services.scan_pipeline import collect, core_runners
from services.scan_pipeline.spec import ScannerSpec
from tests.api.memdb import MemDB
from tests.pull_requests.test_scan import _run

SEMGREP = Path(__file__).resolve().parents[2] / ".tools" / "bin" / "semgrep"
RULE = """rules:
  - id: shell-command
    languages: [python]
    severity: ERROR
    message: os.system runs its input as a command
    metadata: {cwe: "CWE-78"}
    pattern: os.system(...)
"""


@pytest.fixture
def real_semgrep(tmp_path, monkeypatch):
    """The installed Semgrep with one local rule; nothing is downloaded."""
    if not SEMGREP.exists():
        pytest.skip("Semgrep is not installed in backend/.tools")
    rules = tmp_path / "rules.yml"
    rules.write_text(RULE)
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")
    monkeypatch.setenv("FORTKNOXX_SEMGREP_RULES", str(rules))
    core_runners.resolve_semgrep.cache_clear()

    def install():
        spec = ScannerSpec("semgrep", None, lambda ctx: core_runners.run_semgrep_scan(ctx.repo_path))
        monkeypatch.setattr(collect, "ALL_SCANNERS", (spec,))
        monkeypatch.setattr(collect, "AGGREGATION", (("add_semgrep", ("semgrep",)),))

    return install


@pytest.mark.asyncio
@pytest.mark.parametrize("folder", ["tests", "test", "vendor", "node_modules", "build", "dist"])
async def test_code_put_in_a_folder_semgrep_skips_is_still_checked(origin, repo, real_semgrep, folder):
    real_semgrep()
    origin.commit(a="1")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(**{f"{folder}__views_dot_py": "import os\n\nos.system(input())\n"})
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=head)
    assert (scan["status"], scan.get("error_message")) == ("completed", None)
    found = db.pull_request_findings.docs
    assert [(f["file_path"], f["pull_request_role"]) for f in found] == [(f"{folder}/views.py", "new")]
    assert not evaluate_gate(scan, found)["passed"], json.dumps(found)


def test_the_target_branchs_own_semgrepignore_is_kept(tmp_path):
    (tmp_path / ".semgrepignore").write_text("vendor/\n")
    scan_every_folder(str(tmp_path))
    assert (tmp_path / ".semgrepignore").read_text() == "vendor/\n"


def test_without_one_an_empty_file_replaces_the_built_in_list(tmp_path):
    scan_every_folder(str(tmp_path))
    assert (tmp_path / ".semgrepignore").read_text() == ""
