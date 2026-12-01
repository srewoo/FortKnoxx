"""Tests for per-scan coverage ledger (services.coverage_ledger)."""

from __future__ import annotations

from services.coverage_ledger import build_coverage_ledger


def test_complete_when_all_scanners_succeed():
    ledger = build_coverage_ledger(
        scan_id="scan-1",
        repo_id="repo-1",
        tier="deep",
        scanner_runs=[
            {"name": "Semgrep", "status": "completed", "duration_ms": 1200, "findings_count": 3},
            {"name": "Trivy", "status": "completed", "duration_ms": 800, "findings_count": 1},
        ],
        findings=[
            {
                "owasp_category": "A03",
                "validation_gate": {"verdict": "likely_real"},
                "adversarial_triage": {"verdict": "verified"},
            },
            {
                "owasp_category": "A05",
                "validation_gate": {"verdict": "likely_noise"},
                "adversarial_triage": {"verdict": "disproved"},
            },
        ],
        triage_meta={"deduped_count": 2, "suppressed_count": 0},
    )

    assert ledger["scan_completeness"] == "COMPLETE"
    assert ledger["scanners_failed_or_skipped"] == []
    assert len(ledger["scanners_executed"]) == 2
    assert set(ledger["owasp_categories_covered"]) == {"A03", "A05"}
    assert ledger["validation_gate_summary"]["likely_real"] == 1
    assert ledger["adversarial_triage_summary"]["verified"] == 1
    assert ledger["adversarial_triage_summary"]["disproved"] == 1


def test_partial_when_any_scanner_fails_or_times_out():
    ledger = build_coverage_ledger(
        scan_id="scan-2",
        repo_id="repo-1",
        tier="fast",
        scanner_runs=[
            {"name": "Semgrep", "status": "completed", "duration_ms": 500, "findings_count": 0},
            {"name": "ZAP", "status": "failed", "duration_ms": 30000, "error": "timeout"},
        ],
        findings=[],
    )

    assert ledger["scan_completeness"] == "PARTIAL"
    assert len(ledger["scanners_failed_or_skipped"]) == 1
    assert ledger["scanners_failed_or_skipped"][0]["name"] == "ZAP"
    assert ledger["scanners_failed_or_skipped"][0]["status"] == "failed"
