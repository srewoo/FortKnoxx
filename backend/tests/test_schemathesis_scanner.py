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


# --- Per-identity runs and spec executability (PRD Part II, task 1.1) ---

import asyncio  # noqa: E402
import json  # noqa: E402

from scanners.schemathesis_scanner import SchemathesisScanner, parse_executability  # noqa: E402
from services.dast_orchestrator import schemathesis_identities  # noqa: E402


def _scenario(label: str, *statuses: int) -> str:
    interactions = {str(i): {"request": {"method": "GET"}, "response": {"status_code": code}}
                    for i, code in enumerate(statuses)}
    return json.dumps({"ScenarioFinished": {"status": "success",
                                            "recorder": {"label": label, "interactions": interactions}}})


def test_should_count_operation_executable_when_any_request_reached_2xx():
    ndjson = "\n".join([
        _scenario("GET /ok", 501, 200),
        _scenario("GET /denied/{id}", 403, 401),
        _scenario("GET /denied/{id}", 404),
        json.dumps({"ScenarioFinished": {"status": "skip", "recorder": {"label": "GET /none"}}}),
        "not json",
    ])
    assert parse_executability(ndjson) == {"operations": 2, "reached_2xx": 1, "ratio": 0.5}


def test_should_report_no_ratio_when_no_requests_were_sent():
    assert parse_executability("") == {"operations": 0, "reached_2xx": 0, "ratio": None}


def test_should_run_once_per_identity_and_tag_findings(monkeypatch):
    calls: list[dict | None] = []

    async def fake_run(self, repo_path, base_url, spec_path, headers, max_examples, timeout_s):
        calls.append(headers)
        if headers and headers.get("Authorization") == "Bearer broken":
            return None
        finding = {"title": "API Server error: GET /x", "severity": "medium"}
        return [finding], {"operations": 4, "reached_2xx": 3, "ratio": 0.75}

    monkeypatch.setattr(SchemathesisScanner, "_run", fake_run)
    identities = [
        {"name": "alice", "headers": {"Authorization": "Bearer a"}},
        {"name": "bob", "headers": {"Authorization": "Bearer b"}},
        {"name": "mallory", "headers": {"Authorization": "Bearer broken"}},
    ]
    result = asyncio.run(SchemathesisScanner().scan_identities(".", identities, base_url="http://x", spec_path="s"))

    assert len(calls) == 3
    assert [f["identity"] for f in result["findings"]] == ["alice", "bob"]
    assert result["findings"][0]["title"].endswith("(as alice)")
    assert result["executability"]["alice"] == {"status": "completed", "operations": 4, "reached_2xx": 3, "ratio": 0.75}
    assert result["executability"]["mallory"]["status"] == "error"


def test_should_build_one_identity_per_configured_auth_profile():
    ids = schemathesis_identities({"bearer_token": "a"}, {"cookie": "sid=b"})
    assert ids == [
        {"name": "primary", "headers": {"Authorization": "Bearer a"}},
        {"name": "secondary", "headers": {"Cookie": "sid=b"}},
    ]
    assert schemathesis_identities(None, None) == [{"name": "anonymous", "headers": {}}]
