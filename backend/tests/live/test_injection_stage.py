"""The injection proofs as a stage of a live scan: when they run, and what the scan says when they do not."""

from __future__ import annotations

import httpx
import pytest

from api.schemas.live_scans import GuardedDastScanRequest
from services import live_injection
from services.live_policy import DAST_ACTIVE, is_intrusive, read_only, steps
from services.live_result import run_fields
from tests.api_testing.injection_apps import Listener, app
from tests.live.support import database, runs, scan, site, stored

pytestmark = pytest.mark.asyncio
ASKED = {"injection_classes": ["sqli"], "probe_paths": ["/sqli/vuln?q=anna"]}


def target(seen: list[httpx.Request]):
    flawed = app(Listener(), seen)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith(("/sqli/", "/people/")):
            return await flawed(request)
        return site(request)

    return handler


def _attacks(seen: list[httpx.Request]) -> list[str]:
    return [str(r.url) for r in seen if "OR" in r.url.query.decode() or "%27" in r.url.query.decode()]


@pytest.fixture
def switched_on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "injection_proofs")


async def test_should_not_list_the_stage_at_all_when_the_scan_did_not_ask_for_it(switched_on):
    db, seen = database(), []
    await scan(db, target(seen), profile="active", probe_paths=["/sqli/vuln?q=anna"])
    assert "InjectionProofs" not in runs(db) and _attacks(seen) == []
    assert run_fields(stored(db))["injection"] is None


async def test_should_send_no_attack_and_say_so_when_the_feature_is_switched_off(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    db, seen = database(), []
    await scan(db, target(seen), profile="active", **ASKED)
    assert runs(db)["InjectionProofs"]["status"] == "not_run"
    assert runs(db)["InjectionProofs"]["error"] == live_injection.OFF and _attacks(seen) == []
    assert stored(db)["injection_proofs"] == {"status": "not_run", "reason": live_injection.OFF}


@pytest.mark.parametrize("profile", ["safe", "passive"])
async def test_should_send_no_attack_in_a_scan_that_only_watches(switched_on, profile):
    db, seen = database(), []
    await scan(db, target(seen), profile=profile, **ASKED)
    assert runs(db)["InjectionProofs"]["error"] == live_injection.NOT_ACTIVE and _attacks(seen) == []


async def test_should_prove_the_flaw_store_the_finding_and_report_every_class(switched_on):
    db, seen = database(), []
    result = await scan(db, target(seen), profile="active", **ASKED)
    found = [f for f in db.vulnerabilities.docs if f.get("test_id") == "FK-INJ001"]
    assert len(found) == 1 and found[0]["proof_outcome"] == "confirmed" and result["findings_count"] >= 1
    assert runs(db)["InjectionProofs"]["status"] == "completed"
    shown = run_fields(stored(db))["injection"]
    assert shown["status"] == "completed" and shown["bodies_sent"] is True
    assert shown["classes"]["sqli"]["confirmed"] == 1 and shown["classes"]["sqli"]["status"] == "ran"
    assert shown["requests_sent"] == len([r for r in seen if r.url.path == "/sqli/vuln"]) > 0
    assert "evidence" not in str(shown) and "zz" not in str(shown)  # numbers and reasons, no request text


async def test_should_reach_a_path_parameter_from_the_known_routes_without_a_live_harvest(switched_on):
    # VAmPI's SQL injection sits in GET /users/v1/{username} and no live API description is served;
    # a route known from the code or the spec must still become an injection candidate.
    db, seen = database(), []
    db.api_spec_routes.docs.append({"repo_id": "r1", "method": "GET", "template": "/people/{name}"})
    await scan(db, target(seen), profile="active", injection_classes=["sqli"])
    found = [f for f in db.vulnerabilities.docs if f.get("test_id") == "FK-INJ001"]
    assert len(found) == 1 and found[0]["proof_outcome"] == "confirmed"
    assert any(r.url.path.startswith("/people/") for r in seen)


async def test_should_say_nothing_was_tested_when_no_input_is_known(switched_on):
    db = database()
    await scan(db, profile="active", injection_classes=["sqli"])
    assert runs(db)["InjectionProofs"]["status"] == "not_run"
    assert runs(db)["InjectionProofs"]["error"].startswith("nothing was tested")


async def test_should_leave_the_stage_out_on_production_without_an_approval_for_attacks(switched_on):
    db, seen = database("production"), []
    await scan(db, target(seen), profile="active", **ASKED)
    skipped = runs(db)["InjectionProofs"]
    assert skipped["status"] == "skipped" and "dast_active" in skipped["error"] and _attacks(seen) == []


async def test_should_run_on_production_with_the_approval_and_send_no_request_with_a_body(switched_on):
    db, seen = database("production"), []
    await scan(db, target(seen), profile="active", production_steps=[DAST_ACTIVE], **ASKED)
    assert runs(db)["InjectionProofs"]["status"] == "completed" and _attacks(seen)
    assert run_fields(stored(db))["injection"]["bodies_sent"] is False
    assert {r.method for r in seen if r.url.path.startswith("/sqli/")} == {"GET"}


async def test_should_refuse_a_stage_that_reaches_production_without_its_approval(switched_on, monkeypatch):
    """Belt and braces: the planner checks again, should the wrapper ever be bypassed."""
    from services.live_context import LiveContext
    from services.live_run import LiveRun
    from tests.api.memdb import MemDB  # noqa: F401

    db = database("production")
    ctx = LiveContext(db=db, scan_id="s1", repo_id="r1", target_url="https://app.example.com", profile="active",
                      injection_classes=["sqli"], probe_paths=["/sqli/vuln?q=anna"])  # fmt: skip
    run = LiveRun(db, "s1", "r1", control=None, ledger=ctx.request_ledger)
    outcome = await live_injection.plan(ctx, run)()
    assert outcome.status == "not_run" and outcome.reason == live_injection.NOT_APPROVED


async def test_should_count_the_proofs_as_attack_traffic_that_needs_an_approval_and_proof_of_control():
    options = {"injection_classes": ["sqli"], "profile": "active"}
    assert steps(options) == {"InjectionProofs": frozenset({DAST_ACTIVE})} and is_intrusive(options)
    kept, skipped = read_only(dict(options), approved=set())
    assert "injection_classes" not in kept and skipped[0]["name"] == "InjectionProofs"
    assert steps({"injection_classes": None}) == {}


async def test_should_turn_the_request_into_the_classes_to_prove():
    from api.routes.live_scans import _injection

    assert _injection(GuardedDastScanRequest()) is None
    assert _injection(GuardedDastScanRequest(injection_classes=["sqli"])) is None  # not asked for
    every = _injection(GuardedDastScanRequest(enable_injection_proofs=True))
    assert len(every) == 8 and "sqli" in every
    some = GuardedDastScanRequest(enable_injection_proofs=True, injection_classes=["xss", "sqli", "xss"])
    assert _injection(some) == ["sqli", "xss"]
    with pytest.raises(ValueError):
        GuardedDastScanRequest(enable_injection_proofs=True, injection_classes=["drop_tables"])
