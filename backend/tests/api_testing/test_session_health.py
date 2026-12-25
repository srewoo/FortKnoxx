"""A session that ends during a scan is noticed, restored, or the tests are skipped."""

from __future__ import annotations

import pytest

from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.verify_login import VerifyContext, verify
from tests.api_testing.login_apps import BASE, ROUTES, SiteApp, client_for, form_recipe

NOTE = Exchange("GET", f"{BASE}/api/notes/1")


async def _verified(app, client):
    session = IdentitySession(Identity("ann", recipe=parse_recipe(form_recipe("ann"))), client)
    assert (await verify(session, VerifyContext(BASE, ROUTES))).state == "verified"
    return session


@pytest.mark.asyncio
@pytest.mark.parametrize("logged_out", ["redirect", "form", "forbidden_form", "anonymous"])
async def test_a_dropped_session_is_logged_in_again(logged_out):
    app = SiteApp(logged_out=logged_out)
    async with client_for(app) as client:
        session = await _verified(app, client)
        app.drop_after = 1
        first = await session.send(NOTE)
        second = await session.send(NOTE)
    assert first.json()["owner"] == "1" and second.json()["owner"] == "1"
    assert session.refreshes == 1 and session.login_record.state == "verified"


@pytest.mark.asyncio
async def test_an_answer_that_hides_the_logout_is_caught_after_the_test():
    app = SiteApp(logged_out="empty")
    async with client_for(app) as client:
        session = await _verified(app, client)
        app.drop_after = 1
        await session.send(NOTE)
        assert (await session.send(NOTE)).json() == {}
        assert await session.still_logged_in() is False
        assert (await session.send(NOTE)).json()["owner"] == "1"


@pytest.mark.asyncio
async def test_a_real_refusal_is_not_taken_for_a_logout():
    app = SiteApp()
    async with client_for(app) as client:
        session = await _verified(app, client)
        answer = await session.send(Exchange("GET", f"{BASE}/api/notes/2"))
    assert answer.status_code == 403 and session.refreshes == 0


@pytest.mark.asyncio
async def test_when_the_session_cannot_be_restored_nothing_is_sent_anonymously():
    app = SiteApp()
    async with client_for(app) as client:
        session = await _verified(app, client)
        app.drop_after, app.relogin_refused = 1, True
        await session.send(NOTE)
        for _ in range(2):
            with pytest.raises(SessionUnavailable, match="ann"):
                await session.send(NOTE)
    assert session.login_record.state == "failed"


@pytest.mark.asyncio
async def test_relogins_are_bounded():
    app = SiteApp()
    async with client_for(app) as client:
        session = await _verified(app, client)
        app.drop_after, app.drops = 1, 99
        with pytest.raises(SessionUnavailable):
            for _ in range(20):
                await session.send(NOTE)
    assert session.refreshes == 3


@pytest.mark.asyncio
async def test_a_run_over_a_dropped_session_records_no_denial_as_anonymous():
    from engines.api_testing.access_runner import AccessRunConfig, run_access_tests

    app = SiteApp(drop_after=3, drops=99, open_notes=True)
    users = [{"identity": Identity(n, recipe=parse_recipe(form_recipe(n)), user_id=i)}
             for n, i in (("ann", "1"), ("bob", "2"))]  # fmt: skip
    async with client_for(app) as client:
        config = AccessRunConfig(base_url=BASE, routes=ROUTES, primary_auth=users[0], secondary_auth=users[1])
        result = await run_access_tests(config, client)
    assert not any(
        o["outcome"] == "not_vulnerable" and o["role"] == "other_user" for o in result["observations"]
    )


@pytest.mark.asyncio
async def test_a_denial_seen_after_a_silent_logout_is_not_recorded():
    from engines.api_testing.login_gate import run_signed_in
    from engines.api_testing.proof import ProofTest, Run, Verdict, run_proof

    app = SiteApp(logged_out="empty")
    async with client_for(app) as client:
        session = await _verified(app, client)
        app.drop_after, app.relogin_refused = 1, True
        await session.send(NOTE)

        async def step() -> Run:
            answer = await session.send(NOTE)
            return Run([], verdict=Verdict("private" in answer.text, "read_back"))

        async def fine() -> Run:
            return Run([])

        async def control() -> Run:
            return Run([], verdict=Verdict(False, "read_back"))

        test = ProofTest("FK-BL001", "t", "CWE-639", "high", "/api/notes/{id}", fine, control, step)
        result = await run_signed_in(test, run_proof)
    assert result.outcome == "skipped" and "ann" in result.reason
