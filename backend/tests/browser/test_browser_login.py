"""The backend's side of a browser login: what it asks for, and what it believes."""

from __future__ import annotations

import asyncio
import os

import httpx
import pytest

from engines.api_testing.browser.contract import BrowserLoginFailed
from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe, swap
from engines.api_testing.recipes import login
from engines.api_testing.verify_login import VerifyContext, verify
from tests.browser.kit import ENV, OK, RECIPE, Broker, app_api, guarded, writes


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_login")


def use(monkeypatch, tmp_path, run_job) -> Broker:
    broker = Broker(tmp_path, run_job)
    monkeypatch.setattr(ENV, lambda: broker)
    return broker


def log_in(recipe: dict | None = None, handler=app_api):
    async def go():
        async with guarded(handler) as client:
            return await login(parse_recipe(recipe or RECIPE), client)

    return asyncio.run(go())


def outcome(recipe: dict | None = None, handler=app_api) -> str:
    with pytest.raises(BrowserLoginFailed) as error:
        log_in(recipe, handler)
    assert "correct horse" not in str(error.value)
    return error.value.outcome


def test_the_result_becomes_ordinary_auth_material(monkeypatch, tmp_path):
    result = {
        **OK,
        "public_headers": {"x-api-key": "public"},
        "cookies": [{"name": "sid", "value": "s1", "path": "/"}],
    }
    broker = use(monkeypatch, tmp_path, writes(result))
    material = log_in()
    assert material.headers == {"authorization": "Bearer tok-1"} and material.cookies == {"sid": "s1"}
    assert material.anonymous_headers == {"x-api-key": "public"}
    assert material.anonymous_cookies == {"visitor": "guest"}
    job = broker.jobs[0]
    assert job["pins"] == [{"host": "app.test", "port": 80, "ip": "10.1.2.3", "kind": "target"}]
    assert job["check_origin"] == "http://app.test"
    assert list(tmp_path.iterdir()) == []


def test_the_totp_secret_never_leaves_the_backend(monkeypatch, tmp_path):
    broker = use(monkeypatch, tmp_path, writes(OK))
    log_in({**RECIPE, "totp_secret": "JBSWY3DPEHPK3PXP"})
    assert "JBSWY3DPEHPK3PXP" not in str(broker.jobs[0]) and broker.jobs[0]["codes"]


def test_a_used_one_time_code_is_not_offered_again(monkeypatch, tmp_path):
    used = {}

    def run_job(job_dir):
        used.setdefault("first", broker.jobs[-1]["codes"][0]["valid_from"])
        writes({**OK, "code_period": used["first"]})(job_dir)

    broker = use(monkeypatch, tmp_path, run_job)
    recipe = {**RECIPE, "username": "reuse@example.test", "totp_secret": "JBSWY3DPEHPK3PXP"}
    log_in(recipe)
    log_in(recipe)
    assert broker.jobs[1]["codes"][0]["valid_from"] == used["first"] + 30


def test_an_identity_provider_is_pinned_by_its_own_public_only_policy(monkeypatch, tmp_path):
    monkeypatch.setenv("FORTKNOXX_LOGIN_IDP_HOSTS", "idp.test")
    broker = use(monkeypatch, tmp_path, writes(OK))
    log_in({**RECIPE, "identity_hosts": ["idp.test"]})
    assert {"host": "idp.test", "port": 443, "ip": "93.184.216.34", "kind": "identity"} in broker.jobs[0][
        "pins"
    ]


def test_a_private_identity_provider_is_refused_although_the_target_may_be_private(monkeypatch, tmp_path):
    monkeypatch.setenv("FORTKNOXX_LOGIN_IDP_HOSTS", "app.test:8443")
    broker = use(monkeypatch, tmp_path, writes(OK))
    assert outcome({**RECIPE, "identity_hosts": ["app.test:8443"]}) == "blocked_host"
    assert broker.jobs == []


@pytest.mark.parametrize("reported", ["credentials_rejected", "unsupported_captcha", "bad_step", "timeout"])
def test_what_the_runner_reports_is_the_reason(monkeypatch, tmp_path, reported):
    use(
        monkeypatch, tmp_path, writes({"version": 1, "outcome": reported, "step_index": 2, "action": "click"})
    )
    assert outcome() == reported


def test_off_unless_switched_on(monkeypatch, tmp_path):
    broker = use(monkeypatch, tmp_path, writes(OK))
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    assert outcome() == "browser_unavailable" and broker.jobs == []


def test_no_broker_means_no_browser(monkeypatch):
    monkeypatch.setattr(ENV, lambda: None)
    assert outcome() == "browser_unavailable"


def test_an_unguarded_client_is_refused(monkeypatch, tmp_path):
    use(monkeypatch, tmp_path, writes(OK))

    async def go():
        async with httpx.AsyncClient() as client:
            await login(parse_recipe(RECIPE), client)

    with pytest.raises(BrowserLoginFailed):
        asyncio.run(go())


def test_a_result_that_is_a_link_to_a_backend_file_is_not_read(monkeypatch, tmp_path):
    secret = tmp_path.parent / "backend-secret.json"
    secret.write_text('{"version": 1, "outcome": "ok", "headers": {"authorization": "stolen"}}')
    use(monkeypatch, tmp_path, lambda job: (job / "result.json").symlink_to(secret))
    assert outcome() == "crashed"


def test_a_pipe_or_an_oversized_or_missing_result_is_not_read(monkeypatch, tmp_path):
    for run_job in (lambda job: os.mkfifo(job / "result.json"),
                    lambda job: (job / "result.json").write_text(" " * 300_000), lambda job: None):  # fmt: skip
        use(monkeypatch, tmp_path, run_job)
        assert outcome() == "crashed"


@pytest.mark.parametrize("hostile", [
    {"headers": {"Host": "elsewhere"}}, {"headers": {"authorization": "a\r\nX: 1"}},
    {"headers": {"x-evil": "1"}}, {"cookies": [{"name": "a", "value": "b; c=d", "path": "/"}]},
    {"public_headers": {"content-length": "0"}}, {"surprise": 1},
])  # fmt: skip
def test_a_hostile_result_is_refused_whole(monkeypatch, tmp_path, hostile):
    use(monkeypatch, tmp_path, writes({**OK, **hostile}))
    assert outcome() == "crashed"


def test_nothing_captured_is_not_a_login(monkeypatch, tmp_path):
    use(monkeypatch, tmp_path, writes({"version": 1, "outcome": "ok"}))
    assert outcome() == "not_verified"


def _verified(monkeypatch, tmp_path, handler):
    use(monkeypatch, tmp_path, writes(OK))

    async def go():
        async with guarded(handler) as client:
            session = IdentitySession(Identity("a", recipe=parse_recipe(RECIPE)), client)
            return await verify(session, VerifyContext("http://app.test", []))

    return asyncio.run(go())


def test_a_session_counts_only_after_the_check_passed_and_a_visitor_failed_it(monkeypatch, tmp_path):
    assert _verified(monkeypatch, tmp_path, app_api).state == "verified"
    assert _verified(monkeypatch, tmp_path, lambda _r: httpx.Response(200, text="hi")).state == "unverified"
    assert _verified(monkeypatch, tmp_path, lambda _r: httpx.Response(401)).state == "failed"


def test_a_check_a_public_key_satisfies_proves_nothing(monkeypatch, tmp_path):
    use(monkeypatch, tmp_path, writes({**OK, "public_headers": {"x-api-key": "public"}}))

    def keyed(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200 if request.headers.get("x-api-key") or "authorization" in request.headers else 401
        )

    async def go():
        async with guarded(keyed) as client:
            session = IdentitySession(Identity("a", recipe=parse_recipe(RECIPE)), client)
            return await verify(session, VerifyContext("http://app.test", []))

    assert asyncio.run(go()).state == "unverified"


def test_a_captured_custom_header_is_masked_in_evidence():
    from engines.api_testing.auth_material import AuthMaterial
    from engines.api_testing.evidence import curl_for, record

    sent = swap(
        Exchange("GET", "http://app.test/x"), AuthMaterial(headers={"X-Org-Secret": "org-secret-value-123"})
    )
    step = record("attack", "primary", sent, None)
    assert "org-secret-value-123" not in str(step) + curl_for(step)


def test_a_stopped_scan_stops_the_container(monkeypatch, tmp_path):
    class Slow(Broker):
        async def run(self, *args, **kwargs):
            await asyncio.sleep(30)

    broker = Slow(tmp_path, lambda job: None)
    monkeypatch.setattr(ENV, lambda: broker)

    async def go():
        async with guarded(app_api) as client:
            task = asyncio.create_task(login(parse_recipe(RECIPE), client))
            await asyncio.sleep(0.2)
            client._transport.policy.stop()
            with pytest.raises(BrowserLoginFailed) as error:
                await asyncio.wait_for(task, 5)
            return error.value.outcome

    assert asyncio.run(go()) == "cancelled"
    assert len(broker.stopped) == 1 and list(tmp_path.iterdir()) == []


def test_the_two_sides_agree_on_the_job_and_result_shapes():
    import importlib.util
    import sys
    from pathlib import Path

    from engines.api_testing.browser import contract as ours
    from engines.api_testing.identities import AUTH_HEADERS

    path = Path(__file__).resolve().parents[3] / "apps/browser-runner/src/fkx_browser/contract.py"
    spec = importlib.util.spec_from_file_location("runner_contract", path)
    theirs = sys.modules["runner_contract"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(theirs)
    for name in ("LoginJob", "LoginResult"):
        assert getattr(ours, name).model_json_schema() == getattr(theirs, name).model_json_schema()
    assert theirs.AUTH_HEADERS == AUTH_HEADERS
