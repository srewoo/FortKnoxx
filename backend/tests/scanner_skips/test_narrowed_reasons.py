"""A report says that the repository narrowed its own scan (platform/V9)."""

from __future__ import annotations

import asyncio

from exporters.html_report import render_html_report
from exporters.sarif import export
from services.pull_requests.report import headline
from services.release_gate import evaluate_gate
from services.scan_pipeline import collect, persist
from services.scan_pipeline.refine import Refined
from services.scan_pipeline.spec import ScannerSpec
from services.scan_pipeline.tracking import ScanContext
from services.scan_state import derive_terminal_status
from utils.scanner_health import ScanExecutionReport

from .helpers import write

SENTENCE = "The repository's .gitleaksignore (2 entries) narrowed what gitleaks reports."
NARROWED = {"scanner": "gitleaks", "reason": "repository_ignore_file", "detail": SENTENCE}


def _run(tmp_path, name="gitleaks"):
    repo = write(tmp_path, {".gitleaksignore": "a\nb\n"})
    report = ScanExecutionReport(scan_id="s")

    async def nothing(_ctx):
        return []

    ctx = ScanContext("r", "s", str(repo), object(), None, None, report)
    asyncio.run(collect.run_spec(ScannerSpec(name, None, nothing), ctx))
    return report


def test_the_status_reasons_name_the_file_without_making_the_scan_partial(tmp_path):
    state, reasons = derive_terminal_status(_run(tmp_path).scanner_details)
    assert state.value == "completed" and reasons == [NARROWED]


def test_a_fortknoxx_ignore_file_that_hid_findings_is_named():
    refined = Refined(
        vulnerabilities=[],
        suppressed=[{"suppressed_reason": "ignore.yml: x", "suppressed_stage": "ignore_rule"}] * 3,
    )
    report = ScanExecutionReport(scan_id="s")
    report.record_scanner_result("semgrep", success=True)  # a scan where nothing ran is failed
    done = persist.build_completion(report, refined, {}, [], [], {}, required_scanners=(), total_files=1)
    assert done["status"] == "completed"
    (reason,) = done["status_reasons"]
    assert reason["reason"] == "repository_ignore_file"
    assert ".fortknoxx/ignore.yml hid 3 findings" in reason["detail"]


def test_an_ignore_file_is_never_listed_as_a_check_that_broke():
    scan = {"status": "partial", "status_reasons": [{"scanner": "trivy", "reason": "failed"}, NARROWED]}
    gate = evaluate_gate(scan, [])
    assert "gitleaks" not in " ".join(gate["reasons"])
    assert headline(scan, {"scan_completeness": "PARTIAL", "breach_count": 0}).endswith(": trivy")


def test_exports_show_the_sentence():
    scan = {"id": "s", "status": "completed", "status_reasons": [NARROWED]}
    assert "narrowed what gitleaks reports" in render_html_report(scan=scan, findings=[])
    (invocation,) = export([], scan=scan)["runs"][0]["invocations"]
    assert invocation["executionSuccessful"]
    (note,) = invocation["toolExecutionNotifications"]
    assert note == {"level": "note", "message": {"text": SENTENCE}}


def test_the_pdf_appendix_shows_the_sentence():
    from reporting.pdf_report import PDFSecurityReport

    flowables = PDFSecurityReport()._appendix({"status_reasons": [NARROWED]})
    assert any("narrowed what gitleaks" in getattr(f, "text", "") for f in flowables)
    assert PDFSecurityReport().generate_report({}, {"status_reasons": [NARROWED]}, []).startswith(b"%PDF")
