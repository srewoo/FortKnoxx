"""A dismissal nobody reviewed cannot open the gate on a later scan, through the real refine path."""

from __future__ import annotations

import asyncio

import pytest

from services import contextual_risk
from services.release_gate import would_fail_gate
from services.scan_pipeline.refine import refine
from services.scan_pipeline.tracking import ScanContext
from tests.api.memdb import MemDB

CVE = "CVE-2024-12345"
RULE = "python.lang.security.audit.weak-hash"


@pytest.fixture(autouse=True)
def kev(monkeypatch):
    """What the CISA feed lists; an empty set is what a feed that is down looks like."""
    listed = {"CVE-2000-0001"}

    async def catalog(*_args, **_kwargs):
        return frozenset(listed)

    async def epss(*_args, **_kwargs):
        return 0.0

    monkeypatch.setattr(contextual_risk, "load_kev_catalog", catalog)
    monkeypatch.setattr(contextual_risk, "_epss_for_cve", epss)
    return listed


@pytest.fixture
def repo(tmp_path):
    body = "import hashlib\ndef find(data):\n    return hashlib.md5(data).hexdigest()\n"
    for rel in ["app/db.py"] + [f"tests/test_{n}.py" for n in range(5)]:
        path = tmp_path / rel
        path.parent.mkdir(exist_ok=True)
        path.write_text(body.replace("find", f"find_{path.stem}"))
    return tmp_path


def _finding(path="app/db.py", severity="high", **over):
    return {"id": path, "title": "Weak hash", "description": "d", "severity": severity,
            "detected_by": "Semgrep", "category": RULE, "cwe": "CWE-327", "file_path": path,
            "line_start": 3, "line_end": 3, "code_snippet": "return hashlib.md5(data).hexdigest()",
            "owasp_category": "A02", **over}  # fmt: skip


def _refine(db, repo, *findings):
    ctx = ScanContext("r", "s", str(repo), None, None, None, None)
    return asyncio.run(refine([dict(f) for f in findings], ctx, db))


def _db() -> MemDB:
    db = MemDB()
    db.scans.docs.append({"id": "s", "repo_id": "r", "profile": "standard"})
    return db


def _dismiss(db, findings, state="not_required"):
    for n, finding in enumerate(findings):
        db.vulnerabilities.docs.append(
            {**finding, "id": f"old-{n}", "repo_id": "r", "scan_id": "old", "triage_status": "false_positive",
             "triage_reason": "constant input", "triage_updated_at": "2026-12-01", "dismissal": {"state": state}}
        )  # fmt: skip


def _all(refined):
    return [*refined.vulnerabilities, *refined.review_findings]


@pytest.mark.parametrize(("state", "hinted"), [("not_required", False), ("approved", True)])
def test_only_reviewed_dismissals_teach_that_a_rule_is_noise_for_a_blocking_finding(repo, state, hinted):
    db = _db()
    tests = [_finding(f"tests/test_{n}.py") for n in range(5)]
    _dismiss(db, _all(_refine(db, repo, *tests)), state)
    out = _refine(db, repo, _finding())
    # A rule's record never moves a critical or high finding out of the gate; it only adds a hint.
    assert [would_fail_gate(f) for f in _all(out)] == [True]
    assert ["noise_hint" in f for f in _all(out)] == [hinted]


def test_unreviewed_dismissals_still_quiet_a_noisy_rule_that_would_not_block(repo):
    db = _db()
    tests = [_finding(f"tests/test_{n}.py", "low") for n in range(5)]
    _dismiss(db, _all(_refine(db, repo, *tests)))
    out = _refine(db, repo, _finding(severity="low"))
    assert "this rule was wrong" in out.review_findings[0]["review_reason"]


def _again_after(db, repo, finding, **over):
    """The second scan's view of a finding that was dismissed, unreviewed, after the first."""
    _dismiss(db, _all(_refine(db, repo, finding)))
    return _all(_refine(db, repo, {**finding, **over}))[0]


def _advisory(severity="high"):
    return {"id": "dep", "title": "lodash 4.17.0: prototype pollution", "description": "d", "severity": severity,
            "detected_by": "OSV Scanner", "category": "dependency", "file_path": "requirements-dev.txt",
            "package": "lodash", "installed_version": "4.17.0", "cve_id": CVE, "line_start": 1}  # fmt: skip


@pytest.mark.parametrize(
    "finding",
    [_finding("tests/test_0.py"), _finding("tests/test_0.py", "critical"), _advisory()],
    ids=["high-in-tests", "critical-in-tests", "dev-only-dependency"],
)
def test_a_dismissal_of_a_finding_the_gate_leaves_out_is_still_remembered(repo, finding):
    again = _again_after(_db(), repo, finding)
    assert again["triage_status"] == "false_positive" and again["dismissal"] == {"state": "not_required"}
    assert not would_fail_gate(again)


def test_with_the_evidence_gate_off_a_test_finding_blocks_and_is_not_inherited(repo, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EVIDENCE_GATE", "0")
    again = _again_after(_db(), repo, _finding("tests/test_0.py"))
    assert again.get("triage_status") != "false_positive" and would_fail_gate(again)


def test_a_finding_that_became_known_exploited_is_not_inherited_as_dismissed(repo, kev):
    finding = _finding(severity="medium", cve_id=CVE)
    db = _db()
    _dismiss(db, _all(_refine(db, repo, finding)))
    kev.add(CVE)
    again = _all(_refine(db, repo, finding))[0]
    assert again["kev"] is True and again.get("triage_status") != "false_positive"
    assert would_fail_gate(again)


def test_while_the_feed_is_down_an_unreviewed_dismissal_of_a_cve_is_not_inherited(repo, kev):
    db = _db()
    finding = _finding(severity="medium", cve_id=CVE)
    _dismiss(db, _all(_refine(db, repo, finding)))
    kev.clear()
    assert _all(_refine(db, repo, finding))[0].get("triage_status") != "false_positive"


@pytest.mark.parametrize("over", [{"cve_id": CVE}, {}])
def test_an_unlisted_medium_finding_keeps_its_dismissal(repo, over):
    again = _again_after(_db(), repo, _finding(severity="medium", **over))
    assert again["triage_status"] == "false_positive"


def test_a_severity_raised_by_a_floor_is_judged_before_inheriting(repo):
    """An AI finding rated low is floored to high (CWE-89) later in the pipeline: it blocks."""
    db = _db()
    finding = _finding(severity="low", detected_by="Scanner (AI)", cwe="CWE-89")
    _dismiss(db, [{**f, "severity": "low"} for f in _all(_refine(db, repo, finding))])
    again = _all(_refine(db, repo, finding))[0]
    assert again["severity"] == "high" and again.get("triage_status") != "false_positive"
