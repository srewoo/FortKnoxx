"""Update proofs use the method the route accepts, and say "not run" when the test itself cannot work."""

from __future__ import annotations

import pytest

from services.access_matrix import build_cells
from tests.api_testing.crud_app import CrudApp, routes
from tests.api_testing.write_path_support import confirmed, run_suite

ITEM = "/api/Notes/{id}"


@pytest.mark.asyncio
async def test_should_confirm_a_write_flaw_on_a_patch_only_api():
    app = CrudApp("bola_patch", updates=("PATCH",))
    result = await run_suite(app, routes("PATCH"))
    assert [f["method"] for f in confirmed(result, "FK-BL005")] == ["PATCH"]
    assert build_cells(result["observations"])[f"PATCH {ITEM}"]["other_user"] == "allowed"
    assert not app.sent("PUT")


@pytest.mark.asyncio
async def test_should_report_one_missing_check_once_and_name_both_methods():
    app = CrudApp("bola_put", "bola_patch", updates=("PUT", "PATCH"))
    result = await run_suite(app, routes("PUT", "PATCH"))
    [found] = confirmed(result, "FK-BL005")
    assert (found["method"], found["methods"]) == ("PUT", ["PUT", "PATCH"])
    assert "PUT and PATCH" in found["description"]
    cells = build_cells(result["observations"])
    assert {cells[f"{m} {ITEM}"]["other_user"] for m in ("PUT", "PATCH")} == {"allowed"}


@pytest.mark.asyncio
async def test_should_report_one_probe_finding_for_both_methods(monkeypatch):
    from engines.api_testing.probe_confirm import confirm_probe_findings
    from engines.specialized import write_access_probe
    from tests.api_testing.crud_app import COLLECTION, A, B
    from tests.api_testing.write_path_support import client_for

    monkeypatch.setattr(write_access_probe, "validate_target_url", lambda url, **_: url)
    app = CrudApp("bola_put", "bola_patch", updates=("PUT", "PATCH"))
    async with client_for(app) as client:
        found = await write_access_probe.WriteAccessProbe(allow_private=True).probe(
            "http://app.test", collections=[COLLECTION], primary_auth=A, secondary_auth=B, http_client=client
        )
        decided = await confirm_probe_findings(found, client, A, B)
    writes = [f for f in decided if f["title"].endswith("(cross-user write)")]
    assert [f["methods"] for f in writes] == [["PUT", "PATCH"]]
    assert writes[0]["proof_outcome"] == "confirmed"


@pytest.mark.asyncio
async def test_should_find_the_open_patch_beside_a_protected_put():
    app = CrudApp("bola_patch", updates=("PUT", "PATCH"))
    result = await run_suite(app, routes("PUT", "PATCH"))
    cells = build_cells(result["observations"])
    assert cells[f"PATCH {ITEM}"]["other_user"] == "allowed"
    assert cells[f"PUT {ITEM}"]["other_user"] == "denied"


@pytest.mark.asyncio
async def test_should_report_a_protected_patch_route_as_denied():
    result = await run_suite(CrudApp(updates=("PATCH",)), routes("PATCH"))
    assert not confirmed(result, "FK-BL005")
    assert build_cells(result["observations"])[f"PATCH {ITEM}"]["other_user"] == "denied"


@pytest.mark.asyncio
async def test_should_not_call_a_route_safe_when_it_does_not_take_the_method():
    app = CrudApp(updates=())  # the inventory says PATCH, the application answers 405
    result = await run_suite(app, routes("PATCH"))
    assert f"PATCH {ITEM}" not in build_cells(result["observations"])
    assert any(
        e["test_id"] == "FK-BL005" and "does not accept PATCH" in e["reason"]
        for e in result["summary"]["not_run"]
    )


@pytest.mark.asyncio
async def test_should_report_a_rejected_test_body_as_not_run_and_not_as_safe():
    result = await run_suite(CrudApp("strict"), routes("PUT"))
    reasons = {e["test_id"]: e["reason"] for e in result["summary"]["not_run"]}
    for test_id in ("FK-BL005", "FK-BL006", "FK-MA002", "FK-BL013"):
        assert "the application rejected the test body" in reasons[test_id]
    assert not any(key.startswith(("PUT ", "DELETE ")) for key in build_cells(result["observations"]))


@pytest.mark.asyncio
async def test_should_retest_a_patch_finding_with_patch():
    from engines.api_testing.proof import run_proof
    from engines.api_testing.retest import build_retest, retest_record_from_finding
    from tests.api_testing.write_path_support import client_for, sessions_for

    app = CrudApp("bola_patch", updates=("PATCH",))
    finding = confirmed(await run_suite(app, routes("PATCH")), "FK-BL005")[0]
    app.requests.clear()
    record = retest_record_from_finding(finding)
    async with client_for(app) as client:
        by_name = sessions_for(client)
        roles = {"owner": by_name["primary"], "attacker": by_name["secondary"]}
        result = await run_proof(build_retest(record, roles))
    assert result.outcome == "confirmed" and not app.sent("PUT")


@pytest.mark.asyncio
async def test_should_let_the_write_probe_use_patch(monkeypatch):
    import socket

    from engines.specialized.write_access_probe import WriteAccessProbe
    from tests.api_testing.crud_app import BASE, A, B
    from tests.api_testing.write_path_support import client_for

    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    app = CrudApp("bola_patch", updates=("PATCH",))
    async with client_for(app) as client:
        found = await WriteAccessProbe().probe(
            BASE, collections=["/api/Notes"], primary_auth=A, secondary_auth=B, http_client=client
        )
    assert [f["method"] for f in found if f["replay"]["kind"] == "bola_update"] == ["PATCH"]
    assert app.notes == {}


@pytest.mark.asyncio
async def test_should_confirm_a_patch_only_flaw_through_the_agent():
    from engines.agent_pentest import coverage
    from engines.agent_pentest.hypotheses import Claim, run_hypothesis
    from tests.api_testing.write_path_support import agent_session, client_for

    app = CrudApp("bola_patch", updates=("PATCH",))
    async with client_for(app) as client:
        s = agent_session(client, routes("PATCH"))
        record = await run_hypothesis(s, Claim("object_write", "/api/Notes", "primary", "secondary"), "why")
        states = {(c.kind, c.method): v for c, v in coverage.states(s).items()}
    assert (record.outcome, record.method, record.finding["method"]) == ("confirmed", "PATCH", "PATCH")
    assert states[("object_write", "PATCH")] == "confirmed" and ("object_write", "PUT") not in states


@pytest.mark.asyncio
async def test_should_make_the_agent_test_each_update_method():
    from engines.agent_pentest import coverage
    from engines.agent_pentest.hypotheses import Claim, run_hypothesis
    from llm.tool_loop import ToolError
    from tests.api_testing.write_path_support import agent_session, client_for

    app = CrudApp("bola_patch", updates=("PUT", "PATCH"))
    claim = Claim("object_write", "/api/Notes", "primary", "secondary")
    async with client_for(app) as client:
        s = agent_session(client, routes("PUT", "PATCH"))
        first = await run_hypothesis(s, claim, "why")
        assert any(c.method == "PATCH" for c in coverage.untested(s))
        second = await run_hypothesis(s, claim, "why")
        with pytest.raises(ToolError, match="Already tested"):
            await run_hypothesis(s, claim, "why")
    assert (first.method, first.outcome) == ("PUT", "not_vulnerable")
    assert (second.method, second.outcome) == ("PATCH", "confirmed")
