"""Comments that mute a scanner: honoured once merged, never in the pull request that adds them."""

from __future__ import annotations

import pathlib

import pytest

from services.scan_pipeline import collect, runner
from services.scan_pipeline.spec import ScannerSpec
from services.scan_verdict import verdict
from tests.api.memdb import MemDB
from tests.pull_requests.test_scan import _run

pytestmark = pytest.mark.asyncio


def _scanner(directive: str):
    """Reports every ``eval(`` line; flags it when the line carries ``directive``."""

    async def scan(ctx):
        found = []
        for path in sorted(pathlib.Path(ctx.repo_path).glob("*.py")):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if "eval(" not in line:
                    continue
                finding = {"title": "Use of eval", "severity": "high", "category": "sast", "cwe": "CWE-95",
                           "file_path": str(path), "line_start": number, "line_end": number,
                           "detected_by": "x", "code_snippet": line}  # fmt: skip
                if directive in line:
                    finding |= {"inline_suppressed": True, "inline_suppression": directive}
                found.append(finding)
        return found

    return scan


def _use(monkeypatch, directive: str) -> None:
    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("semgrep", None, _scanner(directive)),))


async def _scan(repo, head):
    db = MemDB()
    await db.repositories.insert_one(repo)
    return db, await _run(db, repo, head_sha=head)


async def test_an_existing_comment_is_honoured_in_a_pull_request(origin, repo, monkeypatch):
    _use(monkeypatch, "# nosec B307")
    origin.commit(app_dot_py="eval(a)  # nosec B307\n")
    origin.git("checkout", "-q", "-b", "feature")
    db, scan = await _scan(repo, origin.commit(app_dot_py="eval(a)  # nosec B307\ny = 2\n"))
    assert scan["suppressed_count"] == 1 and not db.pull_request_findings.docs
    assert scan["suppressed_findings"][0]["stage"] == "inline_comment"


async def test_a_comment_the_scanner_still_sees_is_not_honoured_when_added(origin, repo, monkeypatch):
    _use(monkeypatch, "# custom:off")  # a directive the neutering doesn't know
    origin.commit(app_dot_py="x = 1\n")
    origin.git("checkout", "-q", "-b", "feature")
    db, scan = await _scan(repo, origin.commit(app_dot_py="eval(a)  # custom:off\n"))
    (found,) = db.pull_request_findings.docs
    assert "added in this pull request" in found["suppression_note"]
    assert not found["inline_suppressed"] and not (await verdict(db, scan))["passed"]


async def test_a_neutered_comment_leaves_a_note(origin, repo, monkeypatch):
    _use(monkeypatch, "# nosec")
    origin.commit(app_dot_py="x = 1\n")
    origin.git("checkout", "-q", "-b", "feature")
    db, scan = await _scan(repo, origin.commit(app_dot_py="eval(a)  # nosec\n"))
    (found,) = db.pull_request_findings.docs
    assert "added in this pull request" in found["suppression_note"]
    assert scan["suppressed_count"] == 0 and not (await verdict(db, scan))["passed"]


async def test_the_note_survives_the_api_model():
    from api.schemas import Vulnerability

    assert {"suppression_note", "inline_suppressed", "inline_suppression"} <= set(Vulnerability.model_fields)


async def test_a_repository_scan_honours_comments_and_records_them(tmp_path, monkeypatch):
    from services.scan_pipeline.refine import refine
    from services.scan_pipeline.tracking import ScanContext

    (tmp_path / "a.py").write_text("eval(a)  # nosec\n")
    finding = {"title": "t", "severity": "high", "category": "sast", "cwe": "CWE-95", "file_path": "a.py",
               "line_start": 1, "line_end": 1, "detected_by": "x", "inline_suppressed": True,
               "inline_suppression": "# nosec"}  # fmt: skip
    for name in ("DATAFLOW_VERIFY", "REACHABILITY", "TRIAGE_MEMORY"):
        monkeypatch.setenv(f"FORTKNOXX_{name}", "0")
    ctx = ScanContext("r", "s", str(tmp_path), None, None, None, None)
    refined = await refine([finding], ctx, None)
    assert not refined.vulnerabilities and not refined.review_findings
    (hidden,) = refined.suppressed
    assert hidden["stage"] == "inline_comment" and "# nosec" in hidden["suppressed_reason"]


async def test_quality_issues_hidden_by_a_comment_go_to_the_suppressed_store(monkeypatch, tmp_path):
    from services.pull_requests.scan import logger  # noqa: F401
    from services.scan_pipeline.tracking import ScanContext

    async def quality(_ctx):
        return [{"title": "unused", "severity": "low", "file_path": "a.py", "line_start": 1,
                 "inline_suppressed": True, "inline_suppression": "# noqa"}]  # fmt: skip

    async def nothing(*_args, **_kwargs):
        return None

    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("flake8", None, quality),))
    monkeypatch.setattr(collect, "AGGREGATION", (("add_quality", ("flake8",)),))
    monkeypatch.setattr(runner.scan_queue, "write", nothing)
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    report = runner.ScanExecutionReport(scan_id="s")
    ctx = ScanContext("r", "s", str(tmp_path), None, None, None, report)
    found = await runner.analyse(None, ctx, is_main_branch=False)
    assert not found.quality and found.refined.suppressed[0]["stage"] == "inline_comment"
