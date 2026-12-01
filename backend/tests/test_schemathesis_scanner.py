"""Schemathesis v4 wrapper: JUnit parsing, severity classes, base-URL resolution."""

from __future__ import annotations

from pathlib import Path

from scanners.schemathesis_scanner import _api_base_url, parse_junit

JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="schemathesis">
<testcase name="POST /orders">
<failure type="failure" message="1. Test Case ID: a&#10;&#10;- Server error&#10;&#10;- Undocumented HTTP status code&#10;    Received: 500"/>
<failure type="failure" message="1. Test Case ID: b&#10;&#10;- Server error&#10;    Received: 500"/>
<failure type="failure" message="1. Test Case ID: c&#10;&#10;- Authentication declared but not enforced"/>
</testcase>
<testcase name="GET /health"/>
</testsuite></testsuites>"""


def test_should_emit_one_finding_per_operation_and_failure_class():
    findings = parse_junit(JUNIT, "http://app:3000/b2b/v2")
    titles = sorted(f["type"] for f in findings)
    assert titles == ["Authentication declared but not enforced", "Server error", "Undocumented HTTP status code"]
    assert {f["file_path"] for f in findings} == {"/b2b/v2/orders"}


def test_should_rank_auth_bypass_high_and_contract_mismatch_info():
    by_type = {f["type"]: f for f in parse_junit(JUNIT, "http://app:3000/b2b/v2")}
    assert by_type["Authentication declared but not enforced"]["severity"] == "high"
    assert by_type["Server error"]["severity"] == "medium"
    undocumented = by_type["Undocumented HTTP status code"]
    assert undocumented["severity"] == "info" and undocumented["category"] == "api-contract"


def test_should_join_relative_server_path_from_spec_file(tmp_path: Path):
    spec = tmp_path / "swagger.yml"
    spec.write_text("openapi: 3.0.0\nservers:\n  - url: /b2b/v2\npaths: {}\n")
    assert _api_base_url(str(spec), "http://app:3000") == "http://app:3000/b2b/v2"


def test_should_never_follow_absolute_server_off_the_registered_target(tmp_path: Path):
    spec = tmp_path / "openapi.yml"
    spec.write_text("openapi: 3.0.0\nservers:\n  - url: https://evil.example/api\npaths: {}\n")
    assert _api_base_url(str(spec), "http://app:3000") == "http://app:3000"
