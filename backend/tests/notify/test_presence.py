"""Unit 6: "not reported" is only said when the scan could have reported it."""

from __future__ import annotations

import pytest

from services.notify.identity import keys_of, place_of
from services.notify.presence import SCANNER_RUNS, observe, presence
from services.scan_aggregator import ScanAggregator
from services.scan_pipeline.collect import ALL_SCANNERS, DATAFLOW_DETECTOR

FINDING = {"file_path": "app/db.py", "line_start": 3, "title": "SQL injection", "fingerprint": "aaaa",
           "code_snippet": "q = a + b", "cwe": "CWE-89", "detected_by": "Semgrep"}  # fmt: skip


def _row(**extra):
    base = {"aliases": list(keys_of(FINDING, "repository")), "scanners": ["Semgrep"],
            "scan_kind": "repository", "place": place_of(FINDING)}  # fmt: skip
    return {**base, **extra}


def _scan(**extra):
    base = {"id": "s2", "status": "completed", "suppressed_findings": [], "suppressed_count": 0,
            "scanner_runs": [{"name": "semgrep", "status": "completed"}]}  # fmt: skip
    return {**base, **extra}


def _verdict(scan, findings=(), row=None, default_branch=True):
    observed = observe(scan, list(findings), "repository")
    return presence(row or _row(), scan, observed, default_branch=default_branch)


def test_absent_and_present():
    assert _verdict(_scan()) == "absent"
    assert _verdict(_scan(), [FINDING]) == "present"


@pytest.mark.parametrize(
    "scan,row,default_branch",
    [
        (_scan(status="partial"), None, True),
        (_scan(status="failed"), None, True),
        (_scan(scan_type="pull_request"), None, True),
        (_scan(scan_type="dast"), None, True),
        (_scan(scan_type="pentest"), None, True),
        (_scan(execution="runner"), None, True),
        (_scan(), None, False),
        (_scan(scanner_runs=[]), None, True),
        (_scan(scanner_runs=[{"name": "semgrep", "status": "failed"}]), None, True),
        (_scan(), _row(scanners=["Business Logic Scanner (AI)"]), True),
        (_scan(), _row(scanners=["SomethingNew"]), True),
        (_scan(), _row(scanners=[]), True),
        (_scan(), _row(scanners=["Semgrep", "Bandit"]), True),
        (_scan(), _row(scan_kind="live"), True),
        (_scan(suppressed_count=1500), None, True),
        (_scan(suppressed_findings=[FINDING], suppressed_count=1), None, True),
    ],
)
def test_everything_else_is_unknown(scan, row, default_branch):
    assert _verdict(scan, row=row, default_branch=default_branch) == "unknown"


def test_a_suppressed_finding_without_an_identity_keeps_its_file_unknown():
    hidden = {"file_path": "app/db.py", "title": "SQL injection", "suppressed_reason": "ignore.yml"}
    assert _verdict(_scan(suppressed_findings=[hidden], suppressed_count=1)) == "unknown"


def test_every_scanner_name_in_the_table_is_a_real_scanner():
    real = {spec.name for spec in ALL_SCANNERS} | {DATAFLOW_DETECTOR}
    assert set(SCANNER_RUNS.values()) <= real


def test_the_table_knows_what_the_aggregator_writes():
    found = ScanAggregator("r", "s")
    found.add_semgrep([{"check_id": "x", "path": "a.py", "start": {"line": 1}, "extra": {"message": "m"}}])
    found.add_gitleaks([{"File": "a", "StartLine": 1, "RuleID": "r", "Secret": "made-up"}])
    found.add_trivy([{"VulnerabilityID": "CVE-2021-1", "PkgName": "p", "InstalledVersion": "1"}])
    found.add_checkov([{"check_id": "CKV_1", "file_path": "a.tf", "check_name": "n"}])
    found.add_bandit([{"title": "t", "detected_by": "Bandit"}])
    found.add_dataflow([{"title": "t", "detected_by": "FortKnoxx Dataflow"}])
    names = {f["detected_by"] for f in found.vulnerabilities}
    assert len(names) == 6 and all(name.lower() in SCANNER_RUNS for name in names)
