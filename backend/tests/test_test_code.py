"""Findings in test code go to review; real keys and packages don't."""

from __future__ import annotations

import pytest

from engines.triage.evidence_gate import IN_TEST_CODE, review_reason
from engines.triage.test_code import mark_test_code


def _finding(path, **extra):
    base = {"file_path": path, "line_start": 3, "code_snippet": "x", "severity": "high", "cwe": "CWE-89"}
    return {**base, "category": "injection", **extra}


@pytest.mark.parametrize(
    ("path", "is_test"),
    [
        ("pkg/store_test.go", True),
        ("src/test/java/UserDaoTest.java", True),
        ("tests/test_api.py", True),
        ("web/Button.test.jsx", True),
        ("src/contest/latest.py", False),
        ("src/main/java/Attestation.java", False),
        ("src/testing_ground.py", False),
        ("cypress/fixtures/login.js", True),
        ("spec/user_spec.rb", True),
        ("App.Tests/UserTests.cs", True),
        ("src/PaymentIT.java", True),
        # Named like tests, but shipped
        ("src/main/java/app/ABTest.java", False),
        ("src/main/kotlin/AUDIT.kt", False),
        ("src/JobSpec.java", False),
        ("web/ab-test.js", False),
        ("web/speed-test.ts", False),
        ("app/api_spec.py", False),
        ("internal/test/server.go", False),
        ("app/fixtures/loader.py", False),
        ("scripts/test_connection.php", False),
    ],
)
def test_which_files_are_tests(path, is_test):
    found = _finding(path)
    assert mark_test_code([found]) == int(is_test)
    assert review_reason(found) == (IN_TEST_CODE if is_test else None)


def test_a_real_key_counts_wherever_it_is():
    real = _finding("tests/a.py", cwe="CWE-798", category="secret-api_key", severity="critical")
    dummy = {**real, "severity": "medium", "review_hint": "rejected"}
    assert mark_test_code([real, dummy]) == 1 and dummy["in_test_code"]


def test_packages_are_judged_by_their_own_rule():
    assert mark_test_code([_finding("tests/go.mod", category="vulnerable-dependency", package="x")]) == 0


@pytest.mark.parametrize("status", ["confirmed", "remediation"])
def test_a_person_outranks_the_rule_but_a_data_flow_does_not(status):
    found = _finding("a_test.go", in_test_code=True, dataflow={"status": "confirmed"})
    assert review_reason(found) == IN_TEST_CODE
    assert review_reason({**found, "triage_status": status}) is None
