"""What the injection proofs may send, where, and how much (ADR-026)."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing import injection_runner  # noqa: F401 - importing registers every check's payloads
from engines.api_testing.identities import OutOfScope
from engines.api_testing.injection_candidates import candidates_for
from engines.api_testing.injection_common import (
    CLASSES,
    MAX_DELAY_S,
    Candidate,
    Injector,
    PayloadRefused,
    allow,
    allowed,
    fill,
    harmless,
)
from tests.api_testing.injection_apps import BASE, outcomes, prove


def test_should_send_only_templates_that_cannot_change_or_remove_anything():
    for cls in CLASSES:
        assert allowed(cls), f"{cls} registered nothing"
        for template in allowed(cls):
            assert harmless(template) is None, (cls, template)


@pytest.mark.parametrize("template", [
    "'; DROP TABLE users-- ", "' ; DELETE FROM orders-- ", "'; UPDATE users SET role='admin'-- ",
    "; rm -rf /tmp/x", "; echo x > /tmp/fkx", "| tee /tmp/fkx", "; bash -i", "$(reboot)",
    "' UNION SELECT 1 INTO OUTFILE '/tmp/x'-- ", "'; EXEC xp_cmdshell 'dir'-- ",
])  # fmt: skip
def test_should_refuse_to_register_a_template_that_changes_data_or_runs_a_program(template):
    with pytest.raises(PayloadRefused):
        allow("sqli", template)
    assert template not in allowed("sqli")


def test_should_fill_only_registered_templates_and_never_a_longer_wait_than_the_limit():
    with pytest.raises(PayloadRefused):
        fill("cmd", "; sleep 600")
    with pytest.raises(PayloadRefused):
        fill("cmd", "; sleep {n}", n=MAX_DELAY_S + 1)
    assert fill("cmd", "; sleep {n}", n=MAX_DELAY_S) == f"; sleep {MAX_DELAY_S}"


@pytest.mark.asyncio
async def test_should_stop_at_the_request_allowance_and_never_send_more():
    seen: list = []
    result = await prove("sqli", "/sqli/safe?q=anna", budget=20, seen=seen, classes=["sqli", "ssti", "xss"])
    summary = result["summary"]
    assert len(seen) <= 20 and summary["requests_sent"] <= 20 and summary["requests_sent"] == len(seen)


@pytest.mark.asyncio
async def test_should_share_the_budget_so_no_class_is_starved_by_the_ones_before_it():
    # A small floor per class guarantees the last class still runs even when the first class
    # could spend the whole budget on its own inputs.
    seen: list = []
    result = await prove(
        "sqli", "/sqli/safe?q=anna", budget=60, seen=seen,
        classes=["sqli", "ssti", "xss"],
    )  # fmt: skip
    classes = result["summary"]["classes"]
    assert all(classes[c]["status"] != "not_run" for c in ("sqli", "ssti", "xss")), classes
    assert all(classes[c]["tests"] > 0 for c in ("sqli", "ssti", "xss")), classes


@pytest.mark.asyncio
async def test_should_send_nothing_to_any_address_but_the_scans_target():
    sent: list = []

    async def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        from engines.api_testing.identities import IdentitySession, identity_from_auth_config

        inj = Injector(IdentitySession(identity_from_auth_config("primary", None), client), BASE, 10)
        elsewhere = Candidate("GET", "/x", "https://other.example.net/x", "query", "q")
        with pytest.raises(OutOfScope):
            await inj.send("attack", elsewhere.request("1"))
    assert sent == [] and inj.sent == 0 and inj.refused == ["https://other.example.net/x?q=1"]


@pytest.mark.asyncio
async def test_should_keep_every_request_of_every_class_on_the_target_and_never_call_the_listener_itself():
    seen: list = []
    await prove("cmd", "/cmd/blind?host=a", seen=seen, classes=list(CLASSES))
    assert seen and {r.url.host for r in seen} == {"app.example.com"}
    assert {r.method for r in seen} == {"GET"}  # an input read from an address is never turned into a write


def test_should_leave_out_inputs_that_do_something_belong_elsewhere_or_need_a_body():
    seeds = [{"url": f"{BASE}/notes", "method": "POST", "data": json.dumps({"text": "1"})}]
    urls = [
        "/search?q=1",
        "/logout?next=/",
        "/items/delete?id=3",
        "https://other.example.net/s?q=1",
        "/plain",
    ]
    found = candidates_for(BASE, urls=urls, seeds=seeds, templates=["/items/{id}", "/items/{id}/delete"])
    assert [(c.method, c.template, c.location, c.name) for c in found] == [
        ("GET", "/search", "query", "q"), ("GET", "/items/{id}", "path", "id")]  # fmt: skip
    with_bodies = candidates_for(BASE, seeds=seeds, bodies=True)
    assert [(c.method, c.location, c.name) for c in with_bodies] == [("POST", "body", "text")]


def test_should_cap_the_number_of_inputs(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_INJECTION_MAX_CANDIDATES", "7")
    assert len(candidates_for(BASE, urls=[f"/s?p{i}=1" for i in range(50)])) == 7


@pytest.mark.asyncio
async def test_should_keep_the_test_users_token_out_of_the_stored_evidence():
    result = await prove("sqli", "/sqli/vuln?q=anna", auth={"bearer_token": "sekret-token-123456"})
    assert outcomes(result) == {"FK-INJ001": "confirmed"}
    stored = json.dumps(result["findings"])
    assert "sekret-token-123456" not in stored and "Bearer" not in stored
    assert result["findings"][0]["evidence_bundle"]["reproduce"].startswith("curl -sS -X GET ")


@pytest.mark.asyncio
async def test_should_time_the_target_and_not_the_scans_own_pauses():
    """A rate limit or a back-off after errors delays a request before it is sent: that is not a slow target."""
    import time

    from engines.api_testing.egress import EgressPolicy
    from engines.api_testing.http import build_client
    from engines.api_testing.identities import IdentitySession, identity_from_auth_config

    policy = EgressPolicy(scan_id="s1", allowed_hosts={"app.example.com"}, rate_per_s=4, burst=1,
                          resolver=lambda host, port: ["93.184.216.34"])  # fmt: skip
    async with build_client(policy, inner=httpx.MockTransport(lambda request: httpx.Response(200))) as client:
        inj = Injector(IdentitySession(identity_from_auth_config("primary", None), client), BASE, 10)
        cand = Candidate("GET", "/x", f"{BASE}/x", "query", "q")
        started = time.perf_counter()
        took = [(await inj.send("baseline", cand.request("1")))[2] for _ in range(3)]
        waited = time.perf_counter() - started
    assert waited >= 0.45 and max(took) < 0.1  # two pauses of a quarter second, none of them counted
