"""A draft built from a scan may pre-fill restrictions only (ADR-024).

Anything that would accept an observed access is a suggestion somebody has to pick, or the
first scan of a vulnerable application would bless its flaws.
"""

from __future__ import annotations

from engines.api_testing.expected import AccessPolicy
from engines.api_testing.expected.draft import from_scan


def row(path="/api/orders/{id}", *, method="GET", actor="secondary", outcome="not_vulnerable", refused=True):
    return {"kind": "undeclared", "test_id": "FK-BL001", "method": method, "path": path, "actor": actor,
            "outcome": outcome, "refused": refused}  # fmt: skip


def rules(document):
    return {(r["method"], r["path"]): r["audience"] for r in document["rules"]}


def test_should_prefill_owner_where_other_users_were_really_refused():
    document, suggestions = from_scan([row(), row(actor="anonymous")], None, [])
    assert rules(document) == {("GET", "/api/orders/{id}"): "owner"}
    assert suggestions == []
    AccessPolicy.model_validate(document)


def test_should_never_prefill_a_permission_for_an_access_that_was_seen():
    seen = [
        row(outcome="confirmed", refused=False),
        row(actor="anonymous", outcome="confirmed", refused=False),
    ]
    document, suggestions = from_scan(seen, None, [])
    assert rules(document) == {("GET", "/api/orders/{id}"): "unspecified"}
    offered = {s["audience"] for s in suggestions}
    assert offered == {"public"} and all(s["rule"] == "GET /api/orders/{id}" for s in suggestions)


def test_should_ask_about_signed_in_users_when_only_visitors_were_refused():
    seen = [row(outcome="likely", refused=False), row(actor="anonymous")]
    document, suggestions = from_scan(seen, None, [])
    assert rules(document) == {("GET", "/api/orders/{id}"): "unspecified"}
    assert [s["audience"] for s in suggestions] == ["signed_in"]


def test_should_not_read_an_undecided_test_as_a_refusal():
    document, _ = from_scan([row(refused=False)], None, [])
    assert rules(document) == {("GET", "/api/orders/{id}"): "unspecified"}


def test_should_keep_every_rule_somebody_already_wrote():
    mine = {"roles": [{"name": "user"}],
            "rules": [{"method": "GET", "path": "/api/orders/{id}", "audience": "signed_in", "note": "agreed"}]}  # fmt: skip
    document, _ = from_scan([row(), row(path="/api/notes/{id}")], mine, [])
    assert rules(document) == {("GET", "/api/orders/{id}"): "signed_in", ("GET", "/api/notes/{id}"): "owner"}
    assert document["rules"][0]["note"] == "agreed"


def test_should_point_at_the_guard_the_code_names_without_choosing_roles():
    code = [{"method": "GET", "template": "/api/payroll", "guards": ["require_role('admin')"], "file": "pay.py",
             "line": 9}]  # fmt: skip
    seen = [row(path="/api/payroll", outcome="confirmed", refused=False)]
    document, suggestions = from_scan(seen, None, code)
    assert rules(document) == {("GET", "/api/payroll"): "unspecified"}
    assert any("pay.py:9" in s["text"] and s["audience"] == "roles" for s in suggestions)


def test_should_leave_out_a_path_the_declaration_could_not_hold():
    document, _ = from_scan([row(path="/api/**"), row(path="/api/x y/{id}")], None, [])
    assert document["rules"] == []
