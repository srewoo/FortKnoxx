"""Protecting the scan settings must not take any of the pull request's code out of the scan."""

from __future__ import annotations

import pytest

from services.release_gate import evaluate_gate
from services.scan_pipeline import collect, core_runners
from services.scan_pipeline.spec import ScannerSpec
from tests.api.memdb import MemDB
from tests.pull_requests.test_every_folder import real_semgrep  # noqa: F401 - a fixture
from tests.pull_requests.test_scan import _run

pytestmark = pytest.mark.asyncio

BAD = "import os\n\nos.system(input())\n"
MUTED = "import os\n\nos.system(input())  # nosemgrep\n"


@pytest.fixture
def semgrep(real_semgrep, monkeypatch):  # noqa: F811
    real_semgrep()
    # The options the product passes to Semgrep for this scan, as its own catalogue does.
    run = lambda ctx: core_runners.run_semgrep_scan(ctx.repo_path, ctx.semgrep_large_files)  # noqa: E731
    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("semgrep", None, run),))


async def _scan(repo, head):
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=head)
    return db, scan


def _found(db):
    return {(f["file_path"], f["pull_request_role"]) for f in db.pull_request_findings.docs}


def _passes(db, scan):
    return evaluate_gate(scan, db.pull_request_findings.docs, {"fail_on_severities": ["high"]})["passed"]


def _branch(origin, **base):
    origin.commit(a="1", **base)
    origin.git("checkout", "-q", "-b", "feature")


@pytest.mark.parametrize(
    "path",
    ["_dot_fortknoxx__run_dot_py", "_dot_FortKnoxx__run_dot_py", "_dot_fortknoxx__deep__run_dot_py"],
)
async def test_code_in_the_settings_folder_is_scanned(origin, repo, semgrep, path):
    _branch(origin)
    db, scan = await _scan(repo, origin.commit(**{path: BAD}))
    name = path.replace("__", "/").replace("_dot_", ".")
    assert _found(db) == {(name, "new")} and not _passes(db, scan)


async def test_a_comment_in_the_settings_folder_mutes_nothing(origin, repo, semgrep):
    _branch(origin)
    db, scan = await _scan(repo, origin.commit(_dot_fortknoxx__run_dot_py=MUTED))
    assert _found(db) == {(".fortknoxx/run.py", "new")} and not _passes(db, scan)


async def test_code_next_to_the_target_branchs_ignore_rules_is_scanned(origin, repo, semgrep):
    _branch(origin, _dot_fortknoxx__ignore_dot_yml="rules: []\n")
    db, scan = await _scan(repo, origin.commit(_dot_fortknoxx__run_dot_py=BAD))
    assert _found(db) == {(".fortknoxx/run.py", "new")} and not _passes(db, scan)


@pytest.mark.parametrize(
    "path",
    [
        "_dot_semgrepignore__run_dot_py",
        "sub___dot_semgrepignore__run_dot_py",
        "_dot_fortknoxx__ignore_dot_yml__run_dot_py",
    ],
)
async def test_a_folder_in_place_of_a_settings_file_never_passes(origin, repo, semgrep, path):
    _branch(origin)
    db, scan = await _scan(repo, origin.commit(**{path: BAD}))
    assert scan["status"] == "failed" and "folder" in scan["error_message"]
    assert not _passes(db, scan)


async def test_code_that_replaces_a_folder_of_settings_is_scanned(origin, repo, semgrep):
    _branch(origin, pkg_dot_py___dot_npmrc="x=1\n")
    (origin.path / "pkg.py" / ".npmrc").unlink()
    (origin.path / "pkg.py").rmdir()
    db, scan = await _scan(repo, origin.commit(pkg_dot_py=BAD))
    assert _found(db) == {("pkg.py", "new")} and not _passes(db, scan)


async def test_code_in_a_folder_named_like_a_replaced_settings_file_is_scanned(origin, repo, semgrep):
    _branch(origin, _dot_checkov_dot_yaml="skip-check: []\n")
    (origin.path / ".checkov.yaml").unlink()
    db, scan = await _scan(repo, origin.commit(_dot_checkov_dot_yaml__run_dot_py=BAD))
    assert _found(db) == {(".checkov.yaml/run.py", "new")} and not _passes(db, scan)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("notes_dot_txt", "app_dot_py"),
        ("app_dot_py_dot_disabled", "app_dot_py"),
        ("app_dot_txt", "tool_dot_py"),
        ("docs__run_dot_py", "_dot_github__run_dot_py"),
    ],
)
async def test_a_comment_in_a_file_renamed_into_use_mutes_nothing(origin, repo, semgrep, old, new):
    _branch(origin, **{old: MUTED})
    db, scan = await _scan(repo, origin.commit(**{old: None, new: MUTED}))
    name = new.replace("__", "/").replace("_dot_", ".")
    assert _found(db) == {(name, "new")} and not _passes(db, scan)


async def test_an_accepted_comment_stays_accepted_when_code_is_only_renamed(origin, repo, semgrep):
    _branch(origin, old_dot_py=MUTED)
    db, scan = await _scan(repo, origin.commit(old_dot_py=None, new_dot_py=MUTED))
    assert not _found(db) and _passes(db, scan)


@pytest.mark.parametrize("new", ["new_dot_py", "lib__old_dot_py"])
async def test_a_pure_rename_without_an_earlier_scan_does_not_block(origin, repo, semgrep, new):
    _branch(origin, old_dot_py=BAD)
    db, scan = await _scan(repo, origin.commit(old_dot_py=None, **{new: BAD}))
    assert scan["status"] == "completed" and not _found(db) and _passes(db, scan)


async def test_a_line_added_while_renaming_still_blocks_without_an_earlier_scan(origin, repo, semgrep):
    body = "import os\n\n\ndef a():\n    return 1\n\n\ndef b():\n    return 2\n"
    _branch(origin, old_dot_py=body)
    head = origin.commit(old_dot_py=None, new_dot_py=body + "os.system(input())\n")
    db, scan = await _scan(repo, head)
    assert _found(db) == {("new.py", "new")} and not _passes(db, scan)


@pytest.mark.parametrize("padding", [1_100_000, 3_000_000])
async def test_padding_a_file_does_not_take_it_out_of_the_scan(origin, repo, semgrep, padding):
    _branch(origin)
    db, scan = await _scan(repo, origin.commit(big_dot_py=BAD + "# " + "a" * padding + "\n"))
    assert _found(db) == {("big.py", "new")} and not _passes(db, scan)


async def test_a_workflow_too_large_to_check_is_said_so(origin, repo, semgrep):
    _branch(origin)
    big = "on: push\n# " + "a" * 1_100_000 + "\n"
    _, scan = await _scan(repo, origin.commit(**{"_dot_github__workflows__ci_dot_yml": big}))
    assert scan["status"] == "partial"
    assert {"scanner": "ci_workflow_scanner", "reason": "failed"} in scan["status_reasons"]
    detail = scan["execution_report"]["scanner_details"]["ci_workflow_scanner"]
    assert "ci.yml is over 1 MB" in detail["error_message"]


@pytest.mark.parametrize("path", ["app_dot_js", "lib_dot_ts"])
async def test_a_nul_byte_in_code_is_never_a_clean_result(origin, repo, semgrep, path):
    # Semgrep stops reading JavaScript at a NUL byte and reports no error; Node runs the whole file.
    _branch(origin)
    code = 'const cp = require("child_process");\n// ' + "a" * 9000 + "\0\ncp.exec(process.argv[2]);\n"
    db, scan = await _scan(repo, origin.commit(**{path: code}))
    assert scan["status"] == "partial" and not _passes(db, scan)
    detail = scan["execution_report"]["scanner_details"]["changed_files"]
    assert "NUL byte" in detail["error_message"]


@pytest.mark.parametrize("name", [" x.py", " lead/x.py", "\tx.py"])
async def test_a_path_starting_with_whitespace_is_never_a_clean_result(origin, repo, semgrep, name):
    # Semgrep can leave such a file out of its file list and report no error.
    _branch(origin)
    db, scan = await _scan(repo, origin.commit(**{name.replace("/", "__"): BAD}))
    assert scan["status"] == "partial" and not _passes(db, scan)
    detail = scan["execution_report"]["scanner_details"]["changed_files"]
    assert "whitespace" in detail["error_message"]
