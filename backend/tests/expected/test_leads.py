"""Routes the code scan found without a guard are tried with two users, and each gets an outcome."""

from __future__ import annotations

from engines.api_testing.expected import leads
from tests.expected.test_judge import result

CODE_ROUTES = [
    {"method": "GET", "template": "/api/orders/{orderId}", "file": "orders.py", "line": 12, "guards": []},
    {"method": "DELETE", "template": "/api/orders/{orderId}", "file": "orders.py", "line": 30, "guards": []},
    {
        "method": "GET",
        "template": "/api/admin/users",
        "file": "admin.py",
        "line": 4,
        "guards": ["require_admin"],
    },
    {"method": "GET", "template": "/health", "file": "app.py", "line": 1, "guards": []},
    {"method": "POST", "template": "/login", "file": "auth.py", "line": 9, "guards": []},
]


def test_should_pick_routes_without_a_guard_and_leave_sign_in_and_health_out():
    picked = leads.select(CODE_ROUTES)
    assert [(lead.method, lead.template) for lead in picked] == [
        ("GET", "/api/orders/{orderId}"),
        ("DELETE", "/api/orders/{orderId}"),
    ]
    assert picked[0].file == "orders.py" and picked[0].line == 12


def test_should_add_back_cut_tests_that_target_a_lead_and_no_others():
    picked = leads.select(CODE_ROUTES)
    on_lead, elsewhere = result(target="/api/orders/{id}").test, result(target="/api/notes/{id}").test
    assert leads.add_back(picked, [elsewhere, on_lead]) == [on_lead]
    assert leads.add_back(picked, [on_lead] * 150, limit=100) == [on_lead] * 100
    assert leads.add_back([], [on_lead]) == []


def test_should_give_every_lead_an_outcome_and_never_call_an_untried_one_safe():
    picked = leads.select(CODE_ROUTES)
    report = leads.report(picked, [result(outcome="confirmed"), result(outcome="not_vulnerable", status=403)])
    by_route = {(row["method"], row["template"]): row for row in report["items"]}
    assert by_route[("GET", "/api/orders/{orderId}")]["outcome"] == "confirmed"  # the strongest result wins
    untried = by_route[("DELETE", "/api/orders/{orderId}")]
    assert untried["outcome"] == "could_not_test" and untried["tests"] == 0
    assert report["total"] == 2 and report["by_outcome"] == {"confirmed": 1, "could_not_test": 1}


def test_should_call_a_tried_and_refused_lead_not_reproduced():
    picked = leads.select(CODE_ROUTES[:1])
    report = leads.report(picked, [result(outcome="not_vulnerable", status=403)])
    assert report["items"][0]["outcome"] == "not_reproduced"


def test_should_read_guards_for_the_function_level_candidates():
    assert leads.guards(CODE_ROUTES) == {("GET", "/api/admin/users"): ["require_admin"]}
