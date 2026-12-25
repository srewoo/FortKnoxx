"""Evidence gate + Semgrep snippet recovery."""

from __future__ import annotations

from pathlib import Path

from engines.triage.evidence_gate import NEEDS_REVIEW, apply_evidence_gate, review_reason
from services.scan_aggregator import _semgrep_snippet


def _f(**kw):
    base = {"detected_by": "Semgrep", "line_start": 23, "code_snippet": "q = f'...{x}'"}
    return {**base, **kw}


def test_should_keep_semgrep_finding_with_location():
    assert review_reason(_f()) is None


def test_should_hold_back_heuristic_engines():
    for engine in ("Auth Scanner (AI)", "Business Logic Scanner (AI)", "api_fuzzer", "ML Pattern Detector (experimental)"):
        assert review_reason(_f(detected_by=engine)) == "heuristic engine without runtime verification"


def test_should_hold_back_file_level_claims_without_snippet():
    assert review_reason(_f(line_start=1, code_snippet="")) == "no source location (file-level claim)"
    assert review_reason(_f(line_start=0, code_snippet=None)) == "no source location (file-level claim)"


def test_should_keep_line_one_finding_that_carries_code():
    assert review_reason(_f(line_start=1, code_snippet="const key = 'AKIA...'")) is None


def test_should_keep_runtime_or_dataflow_confirmed_heuristic_findings():
    assert review_reason(_f(detected_by="api_fuzzer", runtime_verified=True)) is None
    assert review_reason(_f(detected_by="Auth Scanner (AI)", dataflow={"status": "confirmed"})) is None


def test_gate_tags_review_findings_and_never_drops_any():
    findings = [_f(), _f(detected_by="api_fuzzer"), _f(line_start=1, code_snippet="")]
    confirmed, review = apply_evidence_gate(findings)
    assert len(confirmed) + len(review) == 3
    assert [f["triage_tier"] for f in review] == [NEEDS_REVIEW, NEEDS_REVIEW]
    assert all(f.get("review_reason") for f in review)
    assert "triage_tier" not in confirmed[0]


def test_semgrep_snippet_reads_source_when_registry_hides_lines(tmp_path: Path):
    src = tmp_path / "a.ts"
    src.write_text("line1\nconst q = `SELECT ${x}`\nline3\n")
    finding = {"path": str(src), "start": {"line": 2}, "end": {"line": 2}, "extra": {"lines": "requires login"}}
    assert _semgrep_snippet(finding) == "const q = `SELECT ${x}`"


def test_semgrep_snippet_prefers_real_lines_and_survives_missing_files():
    assert _semgrep_snippet({"extra": {"lines": "real code"}}) == "real code"
    assert _semgrep_snippet({"path": "/nope/x.ts", "start": {"line": 3}, "extra": {"lines": "requires login"}}) == ""


def test_should_hold_back_unquoted_attribute_rule_in_angular_templates():
    rule = "generic.html-templates.security.unquoted-attribute-var.unquoted-attribute-var"
    angular = _f(category=rule, file_path="frontend/src/app/navbar/navbar.component.html")
    handlebars = _f(category=rule, file_path="views/dataErasureForm.hbs")
    assert review_reason(angular).startswith("Angular template binding")
    assert review_reason(handlebars) is None


def test_legacy_dedup_keeps_distinct_rules_sharing_a_cwe():
    from utils.false_positive_filter import _create_fingerprint

    base = {"file_path": "server.js", "line_start": 78, "cwe": "CWE-522"}
    a = _create_fingerprint({**base, "category": "express-cookie-session-no-secure"})
    b = _create_fingerprint({**base, "category": "express-cookie-session-default-name"})
    c = _create_fingerprint({**base, "line_start": 79, "category": "express-cookie-session-no-secure"})
    assert a != b and a != c  # the next line is another place


def test_should_keep_dast_findings_located_by_url_and_hold_back_info_alerts():
    dast = {"detected_by": "zap_dast", "category": "DAST", "url": "http://app/rest/user/login", "line_start": 1}
    assert review_reason({**dast, "severity": "high"}) is None
    assert review_reason({**dast, "severity": "info"}) == "informational alert (no vulnerability claimed)"
    prober = {"detected_by": "MultiRoleProber", "file_path": "http://app/rest/basket/1", "line_start": 1, "severity": "high"}
    assert review_reason(prober) is None


def test_alert_calls_go_to_review():
    horusec = {"detected_by": "horusec", "category": "JavaScript Security", "severity": "high"}
    assert "alert()" in review_reason(_f(**horusec, rule_id="HS-JAVASCRIPT-16"))
    assert review_reason(_f(**horusec, rule_id="HS-JAVASCRIPT-2")) is None  # eval()
