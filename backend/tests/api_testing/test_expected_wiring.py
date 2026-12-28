"""A declaration applied to a real run of the access grid (ADR-024), against the fake application."""

from __future__ import annotations

from engines.api_testing.expected import AccessPolicy
from engines.api_testing.expected.apply import Declared
from engines.api_testing.expected.leads import Lead
from tests.api_testing.fake_app import FakeApp
from tests.api_testing.test_access_runner import ROUTES, _run


def _declared(audience: str | None, leads=()) -> Declared:
    policy = None
    if audience:
        rules = [{"method": "GET", "path": "/api/Notes/{id}", "audience": audience}]
        policy = AccessPolicy.model_validate({"roles": [{"name": "user"}], "rules": rules})
    return Declared(policy, 4 if policy else None, ROUTES, list(leads))


def _reads(result):
    return [f for f in result["findings"] if f["test_id"] in ("FK-BL001", "FK-BL002", "FK-BL003")]


def test_should_send_and_report_the_same_with_no_declaration():
    plain = _run(FakeApp("bola_read"))
    judged = _run(FakeApp("bola_read"), expected=_declared(None))
    assert [(f["test_id"], f["proof_outcome"]) for f in judged["findings"]] == [
        (f["test_id"], f["proof_outcome"]) for f in plain["findings"]
    ]
    assert judged["summary"]["tests_run"] == plain["summary"]["tests_run"]
    assert judged["expected"].summary["basis"] == "inferred"
    assert {row["kind"] for row in judged["expected"].rows} == {"undeclared"}


def test_should_keep_a_cross_user_read_the_declaration_refuses():
    judged = _run(FakeApp("bola_read"), expected=_declared("owner"))
    proven = [f for f in _reads(judged) if f["proof_outcome"] == "confirmed"]
    assert proven and "version 4" in proven[0]["description"]
    assert judged["expected"].summary["counts"]["unexpected_access"] >= 1


def test_should_not_report_a_read_every_signed_in_user_is_meant_to_have():
    judged = _run(FakeApp("bola_read"), expected=_declared("signed_in"))
    assert _reads(judged) == []
    listed = [row for row in judged["expected"].rows if row["kind"] == "as_declared" and row["suppressed"]]
    assert listed and listed[0]["rule"] == "GET /api/Notes/{id}"
    # Writes have no rule, so they are judged as before.
    assert any(
        row["kind"] == "undeclared" and row["method"] in ("PUT", "DELETE") for row in judged["expected"].rows
    )


def test_should_report_each_unguarded_route_with_what_the_live_test_saw():
    leads = [Lead("GET", "/api/Notes/{noteId}", "notes.py", 7), Lead("GET", "/api/Ghost/{id}", "ghost.py", 1)]
    judged = _run(FakeApp("bola_read"), expected=_declared(None, leads))
    by_route = {row["template"]: row["outcome"] for row in judged["expected"].summary["route_leads"]["items"]}
    assert by_route == {"/api/Notes/{noteId}": "confirmed", "/api/Ghost/{id}": "could_not_test"}
