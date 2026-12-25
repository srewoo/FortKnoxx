"""The evidence pack must say what ran and how it ended, and claim nothing else."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from auth.models import UserRole
from services.coverage_ledger import build_coverage_ledger
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures

URL = "/api/reports/evidence-pack?repo_id=repo-1&scan_id=scan-1"
RUNS = [
    {"name": "semgrep", "status": "completed", "duration_ms": 5, "findings_count": 1},
    {"name": "trivy", "status": "completed", "duration_ms": 0, "findings_count": 0},
]


@pytest.fixture
def lead(client, db):
    db.scans.docs[0].update(scanner_runs=RUNS)
    return issue(db, "acme", UserRole.SECURITY_LEAD)


def _pack(client, headers) -> tuple[dict[str, str], str]:
    response = client.get(URL, headers=headers)
    assert response.status_code == 200, response.text
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    return {n: archive.read(n).decode() for n in archive.namelist()}, response.headers["content-disposition"]


def test_scanner_health_lists_the_runs_stored_on_the_scan(client, db, lead):
    files, _ = _pack(client, lead)
    health = json.loads(files["scanner_health.json"])
    assert [(r["name"], r["status"]) for r in health["scanner_runs"]] == [
        ("semgrep", "completed"),
        ("trivy", "completed"),
    ]
    assert "- trivy: completed" in files["summary.md"]


def test_the_manifest_states_how_the_scan_ended(client, db, lead):
    files, name = _pack(client, lead)
    manifest = json.loads(files["manifest.json"])
    assert manifest["scan"]["status"] == "completed" and manifest["complete"] is True
    assert "INCOMPLETE" not in name + files["summary.md"]


def test_no_framework_control_is_claimed(client, db, lead):
    files, _ = _pack(client, lead)
    text = files["manifest.json"] + files["summary.md"]
    for claim in ("SOC2_CC", "PCI_6", "PCI_11", "control coverage", "verified by static analysis"):
        assert claim not in text
    assert json.loads(files["manifest.json"])["compliance"]["assessed"] is False


def test_a_partial_scan_is_clearly_marked(client, db, lead):
    reasons = [{"scanner": "gosec", "reason": "failed"}]
    db.scans.docs[0].update(
        status="partial", status_reasons=reasons, warnings=["The target stopped answering."]
    )
    files, name = _pack(client, lead)
    manifest = json.loads(files["manifest.json"])
    assert manifest["complete"] is False and manifest["scan"]["status_reasons"] == reasons
    assert files["summary.md"].splitlines()[2].startswith("**INCOMPLETE")
    assert "gosec" in files["summary.md"] and "stopped answering" in files["summary.md"]
    assert "INCOMPLETE" in name


def test_a_scan_without_recorded_runs_is_not_called_complete(client, db, lead):
    db.scans.docs[0].pop("scanner_runs")
    files, name = _pack(client, lead)
    assert json.loads(files["manifest.json"])["complete"] is False
    assert json.loads(files["scanner_health.json"])["recorded"] is False
    assert "INCOMPLETE" in name


@pytest.mark.parametrize("status", ["failed", "cancelled", "timed_out", "timeout", "running", "queued"])
def test_no_evidence_from_a_scan_without_results(client, db, lead, status):
    db.scans.docs[0]["status"] = status
    response = client.get(URL, headers=lead)
    assert response.status_code == 409 and response.json()["detail"]


def test_a_scan_of_another_repository_is_not_found(client, db, lead):
    url = "/api/reports/evidence-pack?repo_id=repo-1&scan_id=scan-2"
    assert client.get(url, headers=lead).status_code == 404


def test_totals_separate_open_findings_from_dismissed_and_unreviewed_ones(client, db, lead):
    base = {**db.vulnerabilities.docs[0], "severity": "critical"}
    db.vulnerabilities.docs += [
        {**base, "id": "fp", "triage_status": "false_positive"},
        {**base, "id": "nr", "triage_tier": "needs_review"},
        {**base, "id": "open"},
    ]
    files, _ = _pack(client, lead)
    totals = json.loads(files["manifest.json"])["totals"]
    assert totals["findings"] == 4 and totals["open"] == 2
    assert totals["open_critical"] == 1 and totals["open_high"] == 1
    assert totals["needs_review"] == 1 and totals["false_positive"] == 1
    assert len(json.loads(files["findings.json"])) == 4


def _ledger(*failed, completeness=None):
    runs = [{"name": "EndpointDiscovery", "status": "completed"}, {"name": "ZAP", "status": "completed"}]
    return build_coverage_ledger(
        scan_id="scan-1", repo_id="repo-1", tier="standard",
        scanner_runs=[*runs, *failed], findings=[], completeness=completeness,
    )  # fmt: skip


def test_a_live_scan_lists_what_its_coverage_ledger_recorded(client, db, lead):
    db.scans.docs[0].pop("scanner_runs")
    db.scans.docs[0]["coverage_ledger"] = _ledger()
    files, name = _pack(client, lead)
    health = json.loads(files["scanner_health.json"])
    assert [r["name"] for r in health["scanner_runs"]] == ["EndpointDiscovery", "ZAP"]
    assert health["recorded"] is True and "- ZAP: completed" in files["summary.md"]
    assert json.loads(files["manifest.json"])["complete"] is True and "INCOMPLETE" not in name


@pytest.mark.parametrize("status", ["unavailable", "partial", "timeout", "failed", None])
def test_any_run_that_did_not_finish_marks_the_pack_incomplete(client, db, lead, status):
    run = {"name": "trivy", "status": status, "error": "gave up"}
    db.scans.docs[0]["scanner_runs"] = [RUNS[0], run]
    files, name = _pack(client, lead)
    assert json.loads(files["manifest.json"])["complete"] is False and "INCOMPLETE" in name
    assert "trivy" in files["summary.md"].split("## Gaps")[1]


def test_a_partial_coverage_ledger_marks_the_pack_incomplete(client, db, lead):
    db.scans.docs[0].pop("scanner_runs")
    db.scans.docs[0]["coverage_ledger"] = _ledger({"name": "Nuclei", "status": "unavailable"})
    files, name = _pack(client, lead)
    assert "INCOMPLETE" in name and "Nuclei" in files["summary.md"].split("## Gaps")[1]
    db.scans.docs[0].update(scanner_runs=[RUNS[0]], coverage_ledger=_ledger(completeness="PARTIAL"))
    assert "INCOMPLETE" in _pack(client, lead)[1]
