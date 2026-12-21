"""Severity floors (PRD Part II task 1.5)."""

from __future__ import annotations

import pytest

from engines.triage.severity_floors import ORDER, apply_severity_floors, floor_for, load_floors

AI = "Business Logic Scanner (AI)"


def test_should_raise_llm_low_sql_injection_to_high():
    f = {"severity": "low", "cwe": "CWE-89", "detected_by": AI}
    assert apply_severity_floors([f]) == 1
    assert f["severity"] == "high"
    assert f["severity_floor"] == {"from": "low", "to": "high", "cwe": "CWE-89"}


def test_should_never_lower_a_severity():
    f = {"severity": "critical", "cwe": "CWE-79", "detected_by": AI}
    assert apply_severity_floors([f]) == 0
    assert f["severity"] == "critical" and "severity_floor" not in f


@pytest.mark.parametrize("cwe", ["CWE-89", "cwe-89", "CWE-89: SQL Injection", "89", ["CWE-20", "CWE-89"]])
def test_should_parse_common_cwe_spellings(cwe):
    assert floor_for({"cwe": cwe}) == ("CWE-89", "high")


def test_should_pick_strictest_floor_among_several_cwes():
    assert floor_for({"cwe": ["CWE-79", "CWE-78"]}) == ("CWE-78", "critical")


def test_should_leave_deterministic_scanner_severity_alone():
    f = {"severity": "low", "cwe": "CWE-89", "detected_by": "semgrep"}
    assert apply_severity_floors([f]) == 0 and f["severity"] == "low"


def test_should_apply_when_severity_source_is_llm():
    f = {"severity": "info", "cwe": "CWE-918", "detected_by": "triage", "severity_source": "llm"}
    apply_severity_floors([f])
    assert f["severity"] == "high"


def test_should_ignore_unknown_or_missing_cwe():
    findings = [{"severity": "low", "detected_by": AI}, {"severity": "low", "cwe": "CWE-1004", "detected_by": AI}]
    assert apply_severity_floors(findings) == 0


def test_should_be_disabled_by_rollback_flag(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SEVERITY_FLOORS", "0")
    f = {"severity": "low", "cwe": "CWE-89", "detected_by": AI}
    assert apply_severity_floors([f]) == 0


def test_floor_file_uses_only_known_levels_and_canonical_cwes():
    floors = load_floors()
    assert floors and set(floors.values()) <= set(ORDER)
    assert all(k.startswith("CWE-") and k[4:].isdigit() for k in floors)
