"""What the coverage response says about a live or agent run, and what the target page says about proof."""

from __future__ import annotations

from typing import Any

from auth.models import UserRole
from services.live_result import run_fields
from tests.api.live_target_support import (  # noqa: F401 - fixtures
    PUBLIC,
    closed_wire,
    prove,
    register,
    token,
)
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

_SUMMARY: dict[str, Any] = {
    "status": "partial",
    "reason": "1 access tests could not be carried out.",
    "tests_run": 4,
    "tests_skipped": 1,
    "confirmed": 1,
    "needs_review": 2,
    "inconclusive": [{"test_id": "FK-BL001", "target": "/orders/{id}", "reason": "both users got 500"}],
    "not_run": [{"test_id": "FK-BL005", "target": "/orders/{id}", "reason": "no working starting request"}],
    "tests_errored": [{"test_id": "FK-BL006", "target": "/orders/{id}", "reason": "the test itself failed"}],
    "left_out": [{"what": "routes", "count": 12}],
    "sampled": [{"what": "objects", "count": 3}],
    "test_data_left_at": [
        {
            "method": "DELETE",
            "url": "https://app.example.com/orders/9?api_key=s3cret-value",
            "object_id": "9",
            "reason": "not deleted",
        }
    ],
    "identities": [
        {"name": "alice", "login_state": "verified", "reason": ""},
        {"name": "bob", "login_state": "unverified", "reason": "no page shows who is signed in"},
    ],
    "skipped_tests": [{"test": "FK-BL001 /orders/{id}", "reason": "bob was not signed in"}],
    "canary_cleanup_failed": 1,
    "canary_survivors": ["https://app.example.com/notes/4"],
    "canary_unchecked": ["https://app.example.com/notes/5"],
    "context_facts": [{"secret": "must not be served"}],
}


def test_should_report_nothing_recorded_as_null_not_as_empty():
    fields = run_fields({"id": "s", "status": "completed"})

    assert fields == {"warnings": None, "access": None, "injection": None, "agent": None}


def test_should_serve_the_access_summary_through_an_allowlist():
    access = run_fields({"access_suite": _SUMMARY, "warnings": ["w"]})["access"]

    assert access["status"] == "partial" and access["tests_run"] == 4 and access["confirmed"] == 1
    assert access["identities"][1] == {
        "name": "bob",
        "login_state": "unverified",
        "reason": "no page shows who is signed in",
    }
    assert access["tests_errored"][0]["test_id"] == "FK-BL006"
    assert access["skipped_tests"][0]["reason"] == "bob was not signed in"
    assert access["canary_cleanup_failed"] == 1
    assert "context_facts" not in access


def test_should_mask_secrets_in_the_addresses_of_data_left_on_the_target():
    access = run_fields({"access_suite": _SUMMARY})["access"]

    left = access["test_data_left_at"][0]
    assert "s3cret-value" not in left["url"] and left["url"].startswith("https://app.example.com/orders/9")
    assert left["object_id"] == "9" and left["reason"] == "not deleted"
    # Shown to a person, never fetched again: the mask reads as a word, not as %3C…%3E.
    assert left["url"].endswith("?api_key=<masked>")


def test_should_say_how_many_entries_a_cut_list_had():
    many = [{"test_id": "FK-BL001", "target": f"/o/{n}", "reason": "r"} for n in range(450)]

    access = run_fields({"access_suite": {**_SUMMARY, "not_run": many}})["access"]

    assert len(access["not_run"]) == 200
    assert access["totals"]["not_run"] == 450


def test_should_keep_a_suite_that_was_skipped_apart_from_one_that_ran():
    access = run_fields({"access_suite": {"skipped": "needs two identities"}})["access"]

    assert access["skipped"] == "needs two identities"
    assert access["tests_run"] is None and access["identities"] is None


def test_should_serve_why_an_agent_run_stopped():
    record = {
        "stop_reason": "budget",
        "narrative": "n" * 5000,
        "narrative_caveat": "c",
        "limits_reached": ["the run reached its turn, token or cost limit"],
        "finished_by_agent": False,
        "spend": {"cost_usd": 1.5},
        "tests": [{"request": "secret"}],
    }

    agent = run_fields({"pentest": record})["agent"]

    assert agent["stop_reason"] == "budget" and agent["finished_by_agent"] is False
    assert len(agent["narrative"]) == 2000 and agent["narrative_caveat"] == "c"
    assert set(agent) == {
        "stop_reason",
        "narrative",
        "narrative_caveat",
        "limits_reached",
        "finished_by_agent",
    }


def test_should_add_the_run_fields_to_the_coverage_of_a_live_scan(client, db):
    db.scans.docs[0].update(scan_type="dast", access_suite=_SUMMARY, warnings=["Test data was left"])

    body = client.get("/api/scans/detail/scan-1/coverage", headers=token(db, UserRole.DEVELOPER)).json()

    assert body["final"] is True
    assert body["warnings"] == ["Test data was left"]
    assert body["access"]["identities"][0]["login_state"] == "verified"
    assert body["agent"] is None


def test_should_not_serve_the_coverage_of_another_tenants_scan(client, db):
    db.scans.docs[2].update(access_suite=_SUMMARY)

    answer = client.get("/api/scans/detail/scan-3/coverage", headers=token(db, UserRole.DEVELOPER))

    assert answer.status_code == 404


def test_should_say_whether_control_of_the_target_is_proven(client, db, wire):
    register(db)
    headers = token(db, UserRole.DEVELOPER)

    before = client.get("/api/repositories/repo-1/dast-target", headers=headers).json()
    prove(db)
    after = client.get("/api/repositories/repo-1/dast-target", headers=headers).json()

    assert before["verification"] == {
        "status": "unverified",
        "host": None,
        "expires_at": None,
        "pending": False,
    }
    assert (
        after["verification"]["status"] == "verified" and after["verification"]["host"] == "app.example.com"
    )
    assert after["verification"]["expires_at"].startswith("20")


def test_should_show_an_issued_challenge_without_its_token(client, db, wire):
    register(
        db,
        target_verification={"token": "fortknoxx-verify-abc", "host": "app.example.com", "verified_at": None},
    )

    body = client.get("/api/repositories/repo-1/dast-target", headers=token(db, UserRole.DEVELOPER)).json()

    assert body["verification"]["pending"] is True
    assert body["verification"]["publish_at"] == f"{PUBLIC}/.well-known/fortknoxx-verification.txt"
    assert "fortknoxx-verify-abc" not in str(body)


def test_should_report_no_proof_state_for_a_repository_without_a_target(client, db, wire):
    body = client.get("/api/repositories/repo-1/dast-target", headers=token(db, UserRole.DEVELOPER)).json()

    assert body["verification"] is None


def test_should_not_serve_the_target_of_another_tenants_repository(client, db, wire):
    answer = client.get("/api/repositories/repo-3/dast-target", headers=token(db, UserRole.DEVELOPER))

    assert answer.status_code == 404


def test_should_keep_the_sample_the_frontend_tests_use_in_step_with_the_real_answer():
    """``frontend/src/testing/contracts/coverage_live.json`` is what the Run tab's tests render."""
    import json
    from pathlib import Path

    sample = json.loads(
        (Path(__file__).parents[3] / "frontend/src/testing/contracts/coverage_live.json").read_text()
    )
    real = run_fields({"access_suite": _SUMMARY, "warnings": ["w"], "pentest": {"stop_reason": "budget"}})

    assert set(sample) >= {"final", "scan_completeness", "scanners_executed", "scanners_failed_or_skipped"}
    assert set(sample["access"]) == set(real["access"])
    assert set(sample["agent"]) == set(real["agent"])
    for name in ("identities", "test_data_left_at", "not_run", "skipped_tests", "left_out"):
        assert set(sample["access"][name][0]) == set(real["access"][name][0])


def test_should_serve_what_the_request_builder_did_without_any_request_text():
    block = {
        "status": "used", "operations_seen": 2, "operations_built": 1, "not_built_total": 1,
        "not_built": [{"method": "POST", "template": "/api/x", "reason": "no_shape", "body": {"k": "secret"}}],
        "possibly_left": ["http://t.test/api/x?api_key=abc"], "records": ["raw"],
    }  # fmt: skip
    served = run_fields({"access_suite": {"request_building": block}})["access"]["request_building"]
    assert served["status"] == "used" and served["operations_built"] == 1
    assert served["not_built"] == [{"method": "POST", "template": "/api/x", "reason": "no_shape"}]
    assert "abc" not in str(served) and "secret" not in str(served) and "records" not in served


def test_should_say_not_recorded_for_a_scan_from_before_the_request_builder():
    assert run_fields({"access_suite": {"tests_run": 1}})["access"]["request_building"] is None


def test_should_serve_whether_verdicts_were_declared_or_inferred_and_the_route_leads():
    block = {
        "basis": "declared", "feature": "on", "policy_number": 3, "suppressed": 2,
        "counts": {"unexpected_access": 0, "as_declared": 2, "surprise": "x"},
        "rules_matching_no_route": ["GET /api/gone/{id}"], "tenant_isolation": "not_tested: why",
        "route_leads": {"total": 2, "by_outcome": {"confirmed": 1, "could_not_test": 1}, "added_back": 0,
                        "items": [{"method": "GET", "template": "/api/x/{id}", "file": "x.py", "line": 3,
                                   "outcome": "confirmed", "tests": 2, "body": "secret"}]},
        "rows": ["raw"],
    }  # fmt: skip
    served = run_fields({"access_suite": {"expected_access": block}})["access"]["expected_access"]
    assert (served["basis"], served["policy_number"], served["suppressed"]) == ("declared", 3, 2)
    assert served["counts"] == {"unexpected_access": 0, "as_declared": 2}
    assert served["route_leads"]["items"] == [
        {
            "method": "GET",
            "template": "/api/x/{id}",
            "file": "x.py",
            "line": 3,
            "outcome": "confirmed",
            "tests": 2,
        }
    ]
    assert "secret" not in str(served) and "rows" not in served


def test_should_say_not_recorded_for_a_scan_older_than_the_declaration_feature():
    assert run_fields({"access_suite": {"tests_run": 1}})["access"]["expected_access"] is None


_INJECTION = {
    "status": "completed", "reason": "", "requests_sent": 12, "request_allowance": 3000,
    "allowance_used_up": False, "bodies_sent": True, "callbacks": "callbacks are switched off",
    "classes": {"sqli": {"status": "ran", "reason": "", "inputs": 1, "tests": 1, "confirmed": 1, "likely": 0,
                         "refused": 0, "undecided": 0, "not_started": 0, "payloads": ["' OR '1'='1"]}},
    "undecided": [{"class": "sqli", "test_id": "FK-INJ003", "target": "/s", "parameter": "q", "reason": "r",
                   "evidence": {"body": "secret"}}],
    "left_out": [], "inputs": 1, "findings": [{"evidence_bundle": "raw"}],
}  # fmt: skip


def test_should_serve_what_the_injection_proofs_did_without_any_request_text():
    served = run_fields({"injection_proofs": _INJECTION})["injection"]
    assert served["classes"]["sqli"]["confirmed"] == 1 and served["requests_sent"] == 12
    assert served["undecided"] == [
        {"class": "sqli", "test_id": "FK-INJ003", "target": "/s", "parameter": "q", "reason": "r"}]  # fmt: skip
    assert "secret" not in str(served) and "payloads" not in str(served) and "findings" not in served


def test_should_say_not_recorded_for_a_scan_that_did_not_ask_for_injection_proofs():
    assert run_fields({"id": "s"})["injection"] is None


def test_should_keep_the_injection_sample_of_the_frontend_in_step_with_the_real_answer():
    import json
    from pathlib import Path

    sample = json.loads(
        (Path(__file__).parents[3] / "frontend/src/testing/contracts/coverage_live.json").read_text()
    )["injection"]
    real = run_fields({"injection_proofs": _INJECTION})["injection"]
    assert set(sample) == set(real)
    assert set(sample["classes"]["sqli"]) == set(real["classes"]["sqli"])
    assert set(sample["undecided"][0]) == set(real["undecided"][0])
