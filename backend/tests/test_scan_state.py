"""Scan state machine: legacy mapping, legal transitions, PARTIAL derivation."""

from __future__ import annotations

import pytest

from api.schemas import Scan
from services.coverage_ledger import build_coverage_ledger
from services.scan_state import (
    InvalidScanTransition,
    ScanState,
    assert_transition,
    derive_terminal_status,
    is_terminal,
    normalize_status,
    scanner_runs_from_details,
)

OK = {"status": "success", "findings_count": 3}
DISABLED = {"status": "skipped", "skip_reason": "Disabled in settings"}
MISSING = {"status": "failed", "error_message": "Scanner not available/installed"}
CRASHED = {"status": "failed", "error_message": "Trivy exited 2: db error"}


@pytest.mark.parametrize(
    ("legacy", "expected"),
    [
        ("pending", ScanState.QUEUED),
        ("scanning", ScanState.RUNNING),
        ("timeout", ScanState.TIMED_OUT),
        ("completed_with_warnings", ScanState.PARTIAL),
        ("COMPLETED", ScanState.COMPLETED),
        ("", ScanState.QUEUED),
        ("garbage", ScanState.FAILED),
    ],
)
def test_should_map_legacy_status_when_reading_old_documents(legacy, expected):
    assert normalize_status(legacy) == expected


def test_should_serve_canonical_status_when_scan_document_is_legacy():
    assert Scan(repo_id="r", status="scanning").status == "running"
    assert Scan(repo_id="r").status == "queued"


def test_should_allow_forward_transitions_and_reject_leaving_terminal_states():
    assert assert_transition("queued", ScanState.RUNNING) == ScanState.RUNNING
    assert assert_transition("running", ScanState.NORMALIZING) == ScanState.NORMALIZING
    with pytest.raises(InvalidScanTransition):
        assert_transition("completed", ScanState.RUNNING)
    with pytest.raises(InvalidScanTransition):
        assert_transition("queued", ScanState.COMPLETED)
    assert is_terminal("timeout") and not is_terminal("scanning")


def test_should_complete_when_every_attempted_scanner_succeeded():
    state, reasons = derive_terminal_status({"semgrep": OK, "gosec": DISABLED, "grype": MISSING})
    assert state == ScanState.COMPLETED
    assert reasons == []  # optional scanner missing is not a coverage gap


def test_should_be_partial_when_a_scanner_crashed():
    state, reasons = derive_terminal_status({"semgrep": OK, "trivy": CRASHED})
    assert state == ScanState.PARTIAL
    assert reasons == [{"scanner": "trivy", "reason": "failed"}]


def test_should_be_partial_when_a_required_scanner_is_missing_or_never_ran():
    state, reasons = derive_terminal_status(
        {"semgrep": OK, "gitleaks": MISSING}, required_scanners=["gitleaks", "trivy"]
    )
    assert state == ScanState.PARTIAL
    assert {"scanner": "gitleaks", "reason": "required_scanner_unavailable"} in reasons
    assert {"scanner": "trivy", "reason": "required_scanner_not_run"} in reasons


def test_should_fail_when_nothing_succeeded():
    state, _ = derive_terminal_status({"semgrep": CRASHED, "trivy": CRASHED})
    assert state == ScanState.FAILED


def test_should_build_ledger_runs_without_disabled_scanners():
    runs = scanner_runs_from_details({"semgrep": OK, "gosec": DISABLED, "trivy": CRASHED})
    assert [r["name"] for r in runs] == ["semgrep", "trivy"]
    assert runs[1]["status"] == "failed" and "db error" in runs[1]["error"]


def test_should_let_explicit_completeness_override_ledger_derivation():
    runs = [{"name": "grype", "status": "unavailable"}]
    derived = build_coverage_ledger(scan_id="s", repo_id="r", tier="auto", scanner_runs=runs, findings=[])
    explicit = build_coverage_ledger(
        scan_id="s", repo_id="r", tier="auto", scanner_runs=[], findings=[], completeness="PARTIAL"
    )
    assert derived["scan_completeness"] == "PARTIAL"
    assert explicit["scan_completeness"] == "PARTIAL"
