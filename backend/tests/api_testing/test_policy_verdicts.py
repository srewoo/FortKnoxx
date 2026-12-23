"""FKX-POL-001/002/003: intended policy joined with live results and the access matrix."""

from __future__ import annotations

from dataclasses import replace

import pytest

from engines.api_testing.policy import extract_policies, policy_findings, policy_verdicts, static_leads
from tests.api_testing.policy_fixtures import APPS, EXTRA, write_app


def _live(test_id, template, method="GET", **extra):
    return {"id": f"live-{test_id}-{template}", "test_id": test_id, "rule_id": test_id, "file_path": template,
            "method": method, "severity": "high", "runtime_verified": True, "proof_outcome": "confirmed", **extra}


@pytest.fixture
def flask_policies(tmp_path):
    return extract_policies(write_app(tmp_path, APPS["flask"]))


@pytest.fixture
def role_policies(tmp_path):
    return extract_policies(write_app(tmp_path, EXTRA["flask_roles"]))


def test_should_report_missing_check_when_bola_is_confirmed_and_code_has_no_ownership_filter(flask_policies):
    (v,) = policy_verdicts(flask_policies, [_live("FK-BL001", "/notes/7")])

    assert v["rule_id"] == "FKX-POL-001"
    assert v["severity"] == "high"
    assert v["live_findings"][0]["test_id"] == "FK-BL001"
    assert (v["file_path"], v["line_start"]) == ("app.py", 16)
    assert v["runtime_verified"] is True


def test_should_treat_auth_only_guard_as_missing_ownership_check(flask_policies):
    (v,) = policy_verdicts(flask_policies, [_live("FK-BL003", "/invoices/{invoice_id}")])

    assert v["rule_id"] == "FKX-POL-001"
    assert v["intended_policy"]["requires_auth"] is True


def test_should_report_broken_check_when_bola_is_confirmed_despite_declared_ownership(flask_policies):
    (v,) = policy_verdicts(flask_policies, [_live("FK-BL002", "https://app.test/orders/42?x=1")])

    assert v["rule_id"] == "FKX-POL-002"
    assert v["severity"] == "high"
    assert any(e["kind"] == "ownership" for e in v["code_evidence"])
    assert v["live_findings"][0]["id"].startswith("live-FK-BL002")


def test_should_merge_several_live_findings_for_one_route_into_one_verdict(flask_policies):
    live = [_live("FK-BL001", "/notes/{note_id}"), _live("FK-BL005", "/notes/{note_id}", method="PUT")]

    verdicts = policy_verdicts(flask_policies, live)

    assert len(verdicts) == 1
    assert [r["test_id"] for r in verdicts[0]["live_findings"]] == ["FK-BL001"]


def test_should_judge_bfla_findings_by_role_restriction(role_policies, flask_policies):
    (broken,) = policy_verdicts(role_policies, [_live("FK-BL010", "/admin/users/3", method="DELETE")])
    (missing,) = policy_verdicts(flask_policies, [_live("FK-BL010", "/notes/3")])

    assert broken["rule_id"] == "FKX-POL-002"
    assert missing["rule_id"] == "FKX-POL-001"


def test_should_judge_unauthenticated_findings_by_declared_auth(flask_policies):
    broken = policy_verdicts(flask_policies, [_live("FK-BL011", "/orders/{order_id}")])
    missing = policy_verdicts(flask_policies, [_live("FK-BL011", "/notes/{note_id}")])

    assert [v["rule_id"] for v in broken] == ["FKX-POL-002"]
    assert [v["rule_id"] for v in missing] == ["FKX-POL-001"]


def test_should_ignore_unconfirmed_unrelated_and_unmatched_live_findings(flask_policies):
    live = [
        _live("FK-BL001", "/notes/1", proof_outcome="likely", runtime_verified=False),
        _live("FK-BL001", "/notes/1", triage_tier="needs_review"),
        _live("FK-BL013", "/notes/1"),
        _live("FK-BL001", "/nowhere/1"),
    ]

    assert policy_verdicts(flask_policies, live) == []


def test_should_flag_anonymous_reaching_a_route_that_declares_auth(flask_policies):
    matrix = {("GET", "/orders/{order_id}", "anonymous"): "allowed", ("GET", "/orders/{order_id}", "user"): "own_only"}

    (v,) = policy_verdicts(flask_policies, [], matrix)

    assert v["rule_id"] == "FKX-POL-003"
    assert v["severity"] == "medium"
    assert v["roles_reaching"] == ["anonymous"]


def test_should_flag_role_reaching_route_restricted_to_other_roles(role_policies):
    matrix = {
        ("DELETE", "/admin/users/{user_id}", "member"): "allowed",
        ("DELETE", "/admin/users/{user_id}", "admin"): "allowed",
        ("DELETE", "/admin/users/{user_id}", "anonymous"): "denied",
    }

    (v,) = policy_verdicts(role_policies, [], matrix)

    assert v["rule_id"] == "FKX-POL-003"
    assert v["roles_reaching"] == ["member"]


def test_should_report_info_when_runtime_denies_but_code_declares_nothing(flask_policies):
    matrix = {("GET", "/notes/{note_id}", "anonymous"): "denied", ("GET", "/notes/{note_id}", "user"): "allowed"}

    (v,) = policy_verdicts(flask_policies, [], matrix)

    assert v["rule_id"] == "FKX-POL-003"
    assert v["severity"] == "info"
    assert v["triage_tier"] == "needs_review"


def test_should_stay_silent_when_matrix_agrees_with_declared_policy(flask_policies):
    matrix = {("GET", "/orders/{order_id}", "anonymous"): "denied", ("GET", "/orders/{order_id}", "user"): "own_only"}

    assert policy_verdicts(flask_policies, [], matrix) == []


def test_should_mark_leads_refuted_rather_than_dropping_them(flask_policies):
    leads = static_leads(flask_policies, refuted=[("GET", "/notes/{note_id}")])

    by_url = {f["url"]: f for f in leads}

    assert by_url["/notes/{note_id}"]["proof_outcome"] == "refuted"
    assert by_url["/invoices/{invoice_id}"]["proof_outcome"] == "static_lead"


def test_should_not_repeat_a_lead_for_routes_that_already_have_a_verdict(tmp_path):
    root = write_app(tmp_path, APPS["flask"])

    findings = policy_findings(root, [_live("FK-BL001", "/notes/{note_id}")])

    by_rule = [(f["rule_id"], f["url"], f.get("triage_tier", "confirmed")) for f in findings]
    assert ("FKX-POL-001", "/notes/{note_id}", "confirmed") in by_rule
    assert ("FKX-POL-001", "/notes/{note_id}", "needs_review") not in by_rule
    assert ("FKX-POL-001", "/invoices/{invoice_id}", "needs_review") in by_rule


def _copy_in(policy, file):
    return replace(policy, route=replace(policy.route, file=file))


def _lead_files(policies):
    return [f["file_path"] for f in static_leads(policies) if f["url"] == "/notes/{note_id}" and f["method"] == "GET"]


def test_should_list_a_route_once_when_sample_files_repeat_it(flask_policies):
    copies = [_copy_in(p, f"data/static/snippets/fix_{n}.py") for n in (1, 2) for p in flask_policies]
    assert _lead_files([*copies, *flask_policies]) == ["app.py"]
    assert _lead_files(copies) == ["data/static/snippets/fix_1.py"]


def test_should_keep_the_same_route_of_two_services(flask_policies):
    other = [_copy_in(p, "billing/app.py") for p in flask_policies]
    assert _lead_files([*flask_policies, *other]) == ["app.py", "billing/app.py"]


def test_should_not_report_a_sample_when_the_running_copy_has_the_check(flask_policies):
    samples = [_copy_in(p, "docs/app.py") for p in flask_policies]
    checked = [replace(p, ownership_check=True) for p in flask_policies]
    assert _lead_files([*samples, *checked]) == []
