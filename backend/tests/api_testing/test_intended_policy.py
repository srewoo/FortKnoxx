"""Intended-policy extraction (task 4.1, PRD B2): what the code says access should be."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.api_testing.policy import extract_policies, id_params, policy_findings
from tests.api_testing.policy_fixtures import APPS, EXTRA, write_app

REPO_ROOT = Path(__file__).resolve().parents[3]
NODEGOAT = REPO_ROOT / "benchmarks" / "datasets" / "nodegoat"


def _by_prefix(policies, prefix):
    return next(p for p in policies if p.route.template.startswith(prefix))


@pytest.mark.parametrize("framework", sorted(APPS))
def test_should_classify_guarded_owned_guarded_only_and_unguarded_routes_when_extracting(tmp_path, framework):
    policies = extract_policies(write_app(tmp_path, APPS[framework]))

    owned, guarded, bare = (_by_prefix(policies, p) for p in ("/orders", "/invoices", "/notes"))

    assert (owned.requires_auth, owned.ownership_check) == (True, True)
    assert (guarded.requires_auth, guarded.ownership_check) == (True, False)
    assert (bare.requires_auth, bare.ownership_check) == (None, False)
    assert all(p.handler_found for p in (owned, guarded, bare))


@pytest.mark.parametrize("framework", sorted(APPS))
def test_should_cite_file_and_line_for_every_declared_check(tmp_path, framework):
    policies = extract_policies(write_app(tmp_path, APPS[framework]))
    owned = _by_prefix(policies, "/orders")

    kinds = {e.kind for e in owned.evidence}

    assert {"guard", "ownership"} <= kinds
    assert all(e.file and e.line > 0 and e.snippet for e in owned.evidence)


def test_should_leave_ownership_unknown_when_handler_cannot_be_located(tmp_path):
    root = write_app(tmp_path, {"app.js": (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/things/:thingId', isLoggedIn, mysteryHandler);\n")})

    (policy,) = extract_policies(root)

    assert policy.handler_found is False
    assert policy.ownership_check is None
    assert policy.requires_auth is True
    assert "handler not located" in policy.notes[0]


def test_should_ignore_checks_that_only_appear_in_comments(tmp_path):
    root = write_app(tmp_path, {"app.js": (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/alloc/:userId', (req, res) => {\n"
        "  // const { userId } = req.session;\n"
        "  const { userId } = req.params;\n"
        "  Alloc.find({ userId }).then(a => res.json(a));\n"
        "});\n")})

    (policy,) = extract_policies(root)

    assert policy.ownership_check is False


@pytest.mark.parametrize(
    ("fixture", "template", "expected"),
    [
        ("spring_roles", "/admin/users/{userId}", ("admin",)),
        ("flask_roles", "/admin/users/{user_id}", ("admin",)),
        ("nest_public", "/reports/{reportId}", ("admin", "manager")),
    ],
)
def test_should_extract_roles_from_annotations_and_decorators(tmp_path, fixture, template, expected):
    policies = extract_policies(write_app(tmp_path, EXTRA[fixture]))

    policy = next(p for p in policies if p.route.template == template)

    assert policy.roles == expected
    assert policy.evidence_of("role")


def test_should_mark_explicitly_public_routes_as_not_requiring_auth(tmp_path):
    policies = extract_policies(write_app(tmp_path, EXTRA["nest_public"]))

    public = next(p for p in policies if p.route.template.startswith("/health"))

    assert public.requires_auth is False
    assert public.evidence_of("public")


def test_should_attach_casbin_policy_rows_to_matching_routes(tmp_path):
    (policy,) = extract_policies(write_app(tmp_path, EXTRA["casbin"]))

    assert policy.requires_auth is True
    assert {"admin", "clerk"} <= set(policy.roles)
    assert any(e.file == "policy.csv" and e.kind == "policy_file" for e in policy.evidence)


def test_should_attach_rego_allow_rules_to_matching_routes(tmp_path):
    (policy,) = extract_policies(write_app(tmp_path, EXTRA["rego"]))

    assert policy.roles == ("auditor",)
    assert any(e.file == "authz.rego" for e in policy.evidence)


@pytest.mark.parametrize(
    ("template", "expected"),
    [("/orders/{orderId}", ("orderId",)), ("/u/{user_id}/x/{slug}", ("user_id",)), ("/search/{term}", ()), ("/", ())],
)
def test_should_identify_object_id_parameters(template, expected):
    assert id_params(template) == expected


def test_should_return_only_needs_review_leads_when_no_live_results_are_given(tmp_path):
    root = write_app(tmp_path, APPS["flask"])

    findings = policy_findings(root)

    assert {f["url"] for f in findings} == {"/invoices/{invoice_id}", "/notes/{note_id}"}
    for f in findings:
        assert f["category"] == "policy-gap"
        assert f["severity"] == "low"
        assert f["triage_tier"] == "needs_review"
        assert f["runtime_verified"] is False
        assert f["proof_outcome"] == "static_lead"
        assert f["file_path"] == "app.py" and f["line_start"] > 0


def test_should_skip_routes_without_id_parameters_in_static_mode(tmp_path):
    root = write_app(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/ping')\ndef ping():\n    return 'ok'\n")})

    assert policy_findings(root) == []


@pytest.mark.skipif(not NODEGOAT.is_dir(), reason="benchmark dataset not fetched")
def test_should_flag_nodegoat_allocations_as_the_only_insecure_dor_lead():
    policies = extract_policies(str(NODEGOAT))

    alloc = _by_prefix(policies, "/allocations")
    profile = next(p for p in policies if p.route.template == "/profile" and p.route.method == "GET")

    assert (alloc.requires_auth, alloc.ownership_check) == (True, False)
    assert profile.ownership_check is True
    assert [f["url"] for f in policy_findings(str(NODEGOAT))] == ["/allocations/{userId}"]
