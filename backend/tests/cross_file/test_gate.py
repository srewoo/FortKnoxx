"""The weaker verifier must neither erase nor overrule the engine across files (ADR-029)."""

from __future__ import annotations

import pytest

from engines.triage import dataflow_gate
from engines.triage.merge import merge_same_line

ENGINE = {"status": "confirmed", "engine": "opengrep-interfile/2.2.0"}


def _finding(**extra) -> dict:
    return {
        "file_path": "repo.py",
        "line_start": 3,
        "line_end": 3,
        "cwe": "CWE-89",
        "detected_by": "Opengrep cross-file",
        "dataflow": dict(ENGINE),
        "taint_trace": [{"kind": "sink", "file_path": "repo.py", "line": 3, "code": "q"}],
        "cross_file": True,
        **extra,
    }


@pytest.fixture
def verdict(monkeypatch, tmp_path):
    (tmp_path / "repo.py").write_text("x\n" * 5)

    def run(status: str, finding: dict):
        from engines.triage.dataflow.verifier import Verdict

        monkeypatch.setattr(
            dataflow_gate, "verify_file", lambda *a, **k: Verdict(status=status, reason="a constant")
        )
        return dataflow_gate.apply_dataflow_verification([finding], str(tmp_path))

    return run


def test_a_cross_file_finding_the_verifier_disputes_is_kept_with_a_note(verdict):
    kept, suppressed, counts = verdict("refuted", _finding())
    assert suppressed == []
    assert kept[0]["dataflow"] == ENGINE
    assert "a constant" in kept[0]["verifier_note"]
    assert counts["disputed"] == 1


@pytest.mark.parametrize("status", ["confirmed", "unknown", "unsupported"])
def test_the_engines_verdict_is_not_overwritten(verdict, status):
    kept, _, _ = verdict(status, _finding())
    assert kept[0]["dataflow"] == ENGINE
    assert "verifier_note" not in kept[0]


def test_a_flow_inside_one_file_is_still_refutable_and_keeps_its_trace(verdict):
    kept, suppressed, _ = verdict("refuted", _finding(cross_file=False))
    assert kept == []
    assert suppressed[0]["taint_trace"]


def test_other_findings_behave_as_before(verdict):
    plain = _finding(taint_trace=None, cross_file=None, dataflow=None)
    kept, _, _ = verdict("unknown", plain)
    assert kept[0]["dataflow"]["status"] == "unknown"


def test_a_merge_keeps_the_trace_and_raises_the_evidence_level():
    semgrep = {
        "file_path": "repo.py", "line_start": 3, "cwe": "CWE-89", "severity": "high",
        "detected_by": "Semgrep", "evidence_level": "matched",
    }  # fmt: skip
    (merged,) = merge_same_line([semgrep, _finding(severity="high", trace_elided=2)])
    assert merged["taint_trace"] and merged["cross_file"] is True
    assert merged["trace_elided"] == 2
    assert merged["evidence_level"] == "traced"
