"""Results that don't reach the findings list are still on record."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from engines.triage.hidden import STAGES
from scanners.git_history import merge_copies
from services import contextual_risk, hidden_findings
from services.scan_aggregator import ScanAggregator
from services.scan_pipeline import runner
from tests.triage_support import database, offline, run_refine  # noqa: F401 - fixture

pytestmark = pytest.mark.usefixtures("offline")

SECRET = "hunter2-very-secret-value"


@pytest.mark.parametrize(
    "add, raw, where",
    [
        ("add_semgrep", {"path": "a.py", "start": {"line": 3}, "extra": "oops"}, ("a.py", 3)),
        ("add_gitleaks", {"File": "b.py", "StartLine": "x", "Secret": SECRET}, ("b.py", None)),
        ("add_trivy", {"Target": "c.lock", "Title": {"no": 1}}, ("c.lock", None)),
        ("add_checkov", {"file_path": "d.tf", "check_id": 5, "check_name": []}, ("d.tf", None)),
        (
            "add_bandit",
            {"file_path": "e.py", "line_start": 2, "owasp_category": 1, "severity": object()},
            None,
        ),
        ("add_semgrep", "not a result", (None, None)),
    ],
)
def test_a_result_that_cannot_be_read_is_recorded(add, raw, where, monkeypatch):
    aggregator = ScanAggregator(repo_id="r", scan_id="s")
    if where is None:  # dict findings are only refused when completing them fails
        monkeypatch.setattr(
            "services.scan_aggregator.complete_finding", lambda *a: (_ for _ in ()).throw(ValueError(SECRET))
        )
        where = ("e.py", 2)
    getattr(aggregator, add)([raw])
    assert aggregator.vulnerabilities == []
    (entry,) = aggregator.unreadable
    assert entry["suppressed_stage"] == "unreadable" and "unreadable" in STAGES
    assert (entry["file_path"], entry["line_start"]) == where
    assert entry["detected_by"] and entry["title"] and entry["suppressed_reason"]
    assert SECRET not in str(entry)


@pytest.mark.asyncio
async def test_unreadable_results_reach_the_hidden_findings(tmp_path, monkeypatch):
    async def run_all(*_, **__):
        return {}

    async def write(*_):
        return None

    def aggregate(aggregator, _results, _restored=None):
        aggregator.add_semgrep([{"path": "a.py", "extra": "oops"}])

    monkeypatch.setattr(runner, "run_all", run_all)
    monkeypatch.setattr(runner, "aggregate", aggregate)
    monkeypatch.setattr(runner.scan_queue, "write", write)
    ctx = type("Ctx", (), {"repo_id": "r", "scan_id": "s", "repo_path": str(tmp_path), "restored": {}})()
    analysis = await runner.analyse(database(), ctx)
    assert hidden_findings.summary(analysis.refined) == {
        "hidden_total": 1,
        "hidden_counts": {"unreadable": 1},
    }


def _old_secret(path):
    return {
        "_hash": "h",
        "dedup_key": "h",
        "in_history": True,
        "id": path,
        "file_path": path,
        "line_start": 0,
        "line_end": 0,
        "severity": "critical",
        "category": "secret-exposure",
        "cwe": "CWE-798",
        "detected_by": "TruffleHog",
        "title": "AWS key (deleted, but still in the Git history)",
        "description": "d",
        "code_snippet": "abc***",
        "verified": True,
    }


@pytest.mark.asyncio
async def test_every_folded_history_copy_is_recorded(tmp_path):
    merged = merge_copies([_old_secret(f"f{n}.env") for n in range(25)])
    assert len(merged) == 1
    refined = await run_refine(tmp_path, merged, database())
    (kept,) = refined.vulnerabilities + refined.review_findings
    assert "folded_copies" not in kept
    assert {r["file_path"] for r in kept["merged_reports"]} == {f"f{n}.env" for n in range(1, 25)}
    rows = [r for r in hidden_findings.rows(refined) if r["stage"] == "deduplication"]
    assert len(rows) == 24 and {r["merged_into"] for r in rows} == {kept["id"]}


@pytest.mark.asyncio
async def test_a_hanging_exploit_feed_is_cut_off_at_the_deadline(monkeypatch):
    async def hang(*_, **__):
        await asyncio.sleep(1000)

    monkeypatch.setattr(contextual_risk, "_epss_for_cve", hang)
    monkeypatch.setattr(contextual_risk, "_EPSS_DEADLINE_SECONDS", 0.2)
    finding = {"cve_id": "CVE-2024-0001", "severity": "low"}
    scoring = contextual_risk.prioritize([finding], {}, kev_catalog=frozenset({"CVE-2024-0001"}))
    (scored,) = await asyncio.wait_for(scoring, timeout=5)
    assert scored["kev"] and scored["risk_factors"]["sources"]["epss"] is None


@pytest.mark.asyncio
async def test_unreadable_rows_name_no_path_of_the_server(tmp_path, monkeypatch):
    rows = await _unreadable_rows(tmp_path, monkeypatch, keep=None)
    assert [r["file_path"] for r in rows] == ["app.py", "other.py", None]


@pytest.mark.asyncio
async def test_unreadable_rows_of_untouched_files_are_not_in_a_pull_request_scan(tmp_path, monkeypatch):
    rows = await _unreadable_rows(
        tmp_path, monkeypatch, keep=lambda found: [f for f in found if f["file_path"] == "app.py"]
    )
    assert [r["file_path"] for r in rows] == ["app.py", None]  # an unknown file may be a changed one


async def _unreadable_rows(tmp_path, monkeypatch, keep):
    async def run_all(*_, **__):
        return {}

    async def write(*_):
        return None

    def aggregate(aggregator, _, _restored=None):
        paths = (str(tmp_path / "app.py"), str(tmp_path / "other.py"), "/elsewhere/secret.py")
        aggregator.add_semgrep([{"path": p, "start": {"line": 1}, "extra": "oops"} for p in paths])

    monkeypatch.setattr(runner, "run_all", run_all)
    monkeypatch.setattr(runner, "aggregate", aggregate)
    monkeypatch.setattr(runner.scan_queue, "write", write)
    ctx = SimpleNamespace(repo_id="r", scan_id="s", repo_path=str(tmp_path), restored={})
    analysis = await runner.analyse(database(), ctx, keep=keep)
    return [r for r in analysis.refined.suppressed if r["suppressed_stage"] == "unreadable"]


@pytest.mark.parametrize("harmless", [False, True], ids=["counting", "harmless"])
def test_a_history_copy_of_a_current_secret_is_recorded(harmless):
    current = {"_hash": "h", "file_path": "now.env", "description": "d"}
    old = _old_secret("then.env")
    if harmless:
        current["suppressed_reason"] = old["suppressed_reason"] = "a checksum in a lock file"
    [kept] = merge_copies([current, {**old, "_hash": "h"}])
    assert kept["file_path"] == "now.env"
    assert [c["file_path"] for c in kept["folded_copies"]] == ["then.env"]


def test_a_harmless_current_copy_does_not_swallow_a_history_copy_that_counts():
    current = {"_hash": "h", "file_path": "yarn.lock", "description": "d", "suppressed_reason": "checksum"}
    merged = merge_copies([current, {**_old_secret("then.env"), "_hash": "h"}])
    assert [f["file_path"] for f in merged] == ["then.env", "yarn.lock"]


def test_unreadable_trufflehog_lines_are_a_problem_of_the_scan(tmp_path, monkeypatch):
    from scanners import trufflehog_scanner

    problems: list[str] = []
    monkeypatch.setattr(trufflehog_scanner, "scan_problem", lambda text, *a: problems.append(text))
    line = json.dumps(
        {
            "SourceMetadata": {"Data": {"Filesystem": {"file": "a.env"}}},
            "DetectorName": "AWS",
            "Raw": "x" * 20,
        }
    )
    found = trufflehog_scanner.TruffleHogScanner()._parse_output(f"{line}\nnot json\n", str(tmp_path))
    assert len(found) == 1 and len(problems) == 1
