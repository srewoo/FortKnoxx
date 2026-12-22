"""Access matrix: cells, diff, baseline approval and the release gate (task 3.4)."""

from __future__ import annotations

import asyncio

import pytest

from services import access_matrix as mx
from services.release_gate import evaluate_gate
from tests.api.memdb import MemDB

ORDERS = "GET /orders/{id}"
SCAN = {"id": "s2", "repo_id": "r1", "status": "completed"}


def _obs(endpoint, role, outcome):
    return {"endpoint": endpoint, "role": role, "outcome": outcome}


def _run(coro):
    return asyncio.run(coro)


def test_cells_record_facts_and_leave_untested_routes_out():
    cells = mx.build_cells([
        _obs(ORDERS, "other_user", "not_vulnerable"),
        _obs(ORDERS, "anonymous", "confirmed"),
        _obs("PUT /orders/{id}", "other_user", "skipped"),
        _obs("GET /admin", "other_user", "informational"),
    ])  # fmt: skip
    assert cells == {ORDERS: {"other_user": "denied", "anonymous": "allowed"}}


def test_any_observed_access_wins_over_a_refusal():
    for order in (("confirmed", "not_vulnerable"), ("not_vulnerable", "confirmed")):
        assert mx.build_cells([_obs(ORDERS, "other_user", o) for o in order]) == {
            ORDERS: {"other_user": "allowed"}
        }


def test_diff_separates_widening_narrowing_and_new_outsider_access():
    before = {ORDERS: {"other_user": "denied", "anonymous": "allowed"}, "GET /gone": {"anonymous": "allowed"}}
    after = {
        ORDERS: {"other_user": "allowed", "anonymous": "denied"},
        "GET /new/{id}": {"anonymous": "allowed", "admin": "allowed"},
    }
    diff = mx.diff_cells(before, after)
    assert [(c["endpoint"], c["role"]) for c in diff["widened"]] == [(ORDERS, "other_user")]
    assert [(c["endpoint"], c["role"]) for c in diff["narrowed"]] == [(ORDERS, "anonymous")]
    assert [(c["endpoint"], c["role"]) for c in diff["new_outsider_access"]] == [
        ("GET /new/{id}", "anonymous")
    ]
    assert mx.is_widening(diff)
    assert not mx.is_widening(mx.diff_cells(before, {ORDERS: {"other_user": "denied"}}))


async def _seed(db, after, *, partial=False):
    await mx.store_matrix(
        db,
        repo_id="r1",
        scan_id="s1",
        cells={ORDERS: {"other_user": "denied"}, "GET /a": {"anonymous": "denied"}},
    )
    await mx.approve_baseline(db, repo_id="r1", scan_id="s1", approver="lead", reason="reviewed")
    await mx.store_matrix(db, repo_id="r1", scan_id="s2", cells=after, commit_sha="abc1234", partial=partial)


def test_a_removed_ownership_check_fails_the_gate_naming_endpoint_role_and_commit():
    db = MemDB()

    async def flow():
        await _seed(db, {ORDERS: {"other_user": "allowed"}}, partial=True)
        return evaluate_gate(SCAN, [], access=await mx.access_changes(db, SCAN))

    result = _run(flow())
    assert result["passed"] is False
    [reason] = result["reasons"]
    assert ORDERS in reason and "other_user" in reason and "abc1234" in reason


def test_gate_passes_when_access_is_unchanged_or_no_baseline_exists():
    db = MemDB()

    async def flow():
        await _seed(db, {ORDERS: {"other_user": "denied"}})
        return await mx.access_changes(db, SCAN)

    assert evaluate_gate(SCAN, [], access=_run(flow()))["passed"]
    assert _run(mx.access_changes(MemDB(), SCAN)) is None
    assert evaluate_gate(SCAN, [], access=None)["passed"]


def test_policy_can_switch_the_check_off():
    access = {
        "widened": [{"endpoint": ORDERS, "role": "other_user"}],
        "narrowed": [],
        "new_outsider_access": [],
    }
    assert not evaluate_gate(SCAN, [], access=access)["passed"]
    assert evaluate_gate(SCAN, [], {"fail_on_access_widening": False}, access=access)["passed"]


def test_approving_a_partial_scan_keeps_the_rest_of_the_baseline():
    db = MemDB()

    async def flow():
        await _seed(db, {ORDERS: {"other_user": "allowed"}}, partial=True)
        await mx.approve_baseline(db, repo_id="r1", scan_id="s2", approver="lead", reason="intended")
        docs = [d for d in db.access_matrices.docs if d["kind"] == "baseline"]
        return mx.cells_of(docs[-1])

    assert _run(flow()) == {ORDERS: {"other_user": "allowed"}, "GET /a": {"anonymous": "denied"}}


def test_cannot_approve_another_repositorys_scan():
    db = MemDB()

    async def flow():
        await _seed(db, {})
        await mx.approve_baseline(db, repo_id="other", scan_id="s1", approver="lead", reason="x")

    with pytest.raises(LookupError):
        _run(flow())
