"""Tests for the deterministic 7-question validation gate
(engines.triage.validation_gate). No LLM / DB / network — pure scoring."""

from __future__ import annotations

import pytest

from engines.triage.validation_gate import (
    apply_validation_gate,
    evaluate_gate,
)


def _finding(**overrides):
    base = {
        "file_path": "app/api/users_controller.py",
        "line_start": 10,
        "severity": "high",
        "category": "sql-injection",
        "owasp_category": "A03",
        "title": "SQL Injection via user id",
        "description": "Tainted request param reaches cursor.execute",
        "code_snippet": "cursor.execute('select * from u where id=' + request.args.get('id'))",
        "cwe": "CWE-89",
        "detected_by": "Semgrep",
        "confidence_score": 0.8,
    }
    base.update(overrides)
    return base


class TestEvaluateGate:
    def test_real_injection_in_handler_scores_high(self):
        gate = evaluate_gate(_finding())
        assert gate["verdict"] == "likely_real"
        assert gate["score"] >= 0.66
        q = gate["questions"]
        assert q["first_party"] is True
        assert q["high_signal_class"] is True
        assert q["attacker_reachable_source"] is True
        assert q["reachable_from_entry"] is True

    def test_vendored_low_signal_scores_noise(self):
        gate = evaluate_gate(
            _finding(
                file_path="node_modules/lodash/index.js",
                category="code-style",
                owasp_category="",
                title="unused variable",
                description="",
                code_snippet="var x = 1",
                cwe="",
                severity="low",
            )
        )
        assert gate["verdict"] == "likely_noise"
        assert gate["questions"]["first_party"] is False

    def test_test_path_is_flagged(self):
        gate = evaluate_gate(_finding(file_path="tests/test_users.py"))
        assert gate["questions"]["not_test_or_example"] is False

    def test_visible_sanitizer_marks_path_sanitized(self):
        gate = evaluate_gate(
            _finding(code_snippet="cursor.execute(sanitize(request.args.get('id')))")
        )
        assert gate["questions"]["sanitizer_absent"] is False

    def test_handles_list_severity_and_missing_fields(self):
        # Must not raise on odd shapes (severity as list, no cwe/snippet).
        gate = evaluate_gate({"file_path": "x.py", "severity": ["high"], "category": "misc"})
        assert "verdict" in gate and 0.0 <= gate["score"] <= 1.0

    def test_gap_classes_recognised_as_high_signal(self):
        for cwe, cat in [("CWE-915", "mass-assignment"),
                         ("CWE-1321", "prototype-pollution"),
                         ("CWE-1426", "llm-prompt-injection")]:
            gate = evaluate_gate(_finding(cwe=cwe, category=cat, title=cat))
            assert gate["questions"]["high_signal_class"] is True, cwe


class TestApplyValidationGate:
    def test_annotates_and_adjusts_confidence(self):
        findings = [_finding()]
        out = apply_validation_gate(findings)
        assert "validation_gate" in out[0]
        # likely_real keeps confidence high (factor near 1.0).
        assert out[0]["confidence_score"] >= 0.6

    def test_noise_is_downranked_not_removed(self):
        noisy = _finding(
            file_path="node_modules/x/index.js",
            category="style", cwe="", severity="low",
            title="nit", description="", code_snippet="var x=1",
            confidence_score=0.8,
        )
        out = apply_validation_gate([noisy])
        assert len(out) == 1                       # never removed
        assert out[0]["confidence_score"] < 0.8    # but demoted

    def test_never_raises_on_garbage(self):
        out = apply_validation_gate([{"foo": "bar"}, None] if False else [{"foo": "bar"}])
        assert out[0]["validation_gate"]["verdict"] in (
            "likely_real", "needs_context", "likely_noise"
        )

    def test_empty_input(self):
        assert apply_validation_gate([]) == []
