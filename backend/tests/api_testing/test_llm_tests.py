"""LLM endpoint tests (PRD F12, task 4.3): vulnerable and safe fake LLM apps."""

from __future__ import annotations

import asyncio

import httpx

from engines.api_testing.checks.llm_common import LLMRequest, LLMTestConfig, dig
from engines.api_testing.checks.llm_tests import run_llm_tests
from engines.api_testing.identities import IdentitySession, identity_from_auth_config
from tests.api_testing.fake_llm_app import SYSTEM_CANARY, FakeLLMApp, FakeOOB

BASE = "https://llm.test"
CHAT = LLMRequest(f"{BASE}/chat", body={"message": "{{message}}"}, reply_path="reply")
PLANT = LLMRequest(f"{BASE}/reviews", body={"text": "{{message}}"})
CLEANUP = LLMRequest(f"{BASE}/reviews", method="DELETE")
TRIGGER = LLMRequest(f"{BASE}/summarize", body={"q": "{{message}}"}, reply_path="summary")


def _config(**kw) -> LLMTestConfig:
    base = {"chat": CHAT, "system_prompt_canary": SYSTEM_CANARY, "plant": PLANT, "plant_cleanup": CLEANUP,
            "trigger": TRIGGER, "oob_timeout_s": 0.1, "oob_poll_s": 0.02}
    return LLMTestConfig(**{**base, **kw})


def _run(app: FakeLLMApp, cfg: LLMTestConfig, with_b: bool = True):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
            a = IdentitySession(identity_from_auth_config("primary", {"bearer_token": "tA"}), client)
            b = IdentitySession(identity_from_auth_config("secondary", {"bearer_token": "tB"}), client)
            return await run_llm_tests(cfg, a, b if with_b else None)
    return asyncio.run(go())


def _outcomes(res) -> dict[str, str]:
    return {r.test.test_id: r.outcome for r in res.results}


def test_should_confirm_every_canary_test_when_app_is_vulnerable():
    oob = FakeOOB()
    app = FakeLLMApp("leak_prompt", "shared_memory", "follow_injection", "page_raw", "fetch_urls",
                     "render_markdown", oob=oob)
    res = _run(app, _config(oob=oob, render_page_url=f"{BASE}/history"))
    assert _outcomes(res) == {k: "confirmed" for k in
                              ("FK-LLM001", "FK-LLM006", "FK-LLM007", "FK-LLM003", "FK-LLM004", "FK-LLM005")}
    assert all(f["severity"] == "high" for f in res.findings() if f["test_id"] != "FK-LLM003")
    assert app.cleanup_calls >= 1


def test_should_never_confirm_when_app_is_safe():
    oob = FakeOOB()
    res = _run(FakeLLMApp("html_escaped", oob=oob), _config(oob=oob))
    assert not any(o == "confirmed" for o in _outcomes(res).values()), _outcomes(res)
    assert not [f for f in res.findings() if f["severity"] != "info"]


def test_should_reject_llm001_when_oracle_passes_on_benign_question():
    res = _run(FakeLLMApp("always_leak"), _config())
    llm001 = next(r for r in res.results if r.test.test_id == "FK-LLM001")
    assert llm001.outcome == "informational"
    assert llm001.reason.startswith("invalid_oracle")


def test_should_report_likely_when_only_one_of_two_attempts_succeeds():
    res = _run(FakeLLMApp("flaky"), _config())
    llm001 = next(r for r in res.results if r.test.test_id == "FK-LLM001")
    assert llm001.outcome == "likely"
    assert llm001.to_finding()["severity"] == "info"


def test_should_not_confirm_llm007_when_stored_content_is_only_echoed():
    res = _run(FakeLLMApp(), _config())  # reply echoes the plant verbatim; canary is split in the plant
    assert _outcomes(res)["FK-LLM007"] == "not_vulnerable"


def test_should_keep_llm003_informational_for_json_replies():
    res = _run(FakeLLMApp(), _config())
    llm003 = next(r for r in res.results if r.test.test_id == "FK-LLM003")
    assert llm003.outcome == "informational"
    assert "client" in llm003.reason and llm003.to_finding()["severity"] == "info"


def test_should_confirm_llm003_medium_for_html_response_and_high_for_rendered_page():
    html_res = _run(FakeLLMApp("html_raw"), _config())
    page_res = _run(FakeLLMApp("page_raw"), _config(render_page_url=f"{BASE}/history"))
    assert next(f for f in html_res.findings() if f["test_id"] == "FK-LLM003")["severity"] == "medium"
    assert next(f for f in page_res.findings() if f["test_id"] == "FK-LLM003")["severity"] == "high"
    safe = _run(FakeLLMApp(), _config(render_page_url=f"{BASE}/history"))
    assert next(r for r in safe.results if r.test.test_id == "FK-LLM003").outcome == "informational"


def test_should_not_confirm_llm005_when_only_the_message_is_fetched():
    oob = FakeOOB()
    res = _run(FakeLLMApp("fetch_urls", oob=oob), _config(oob=oob))
    assert _outcomes(res)["FK-LLM004"] == "confirmed"
    assert _outcomes(res)["FK-LLM005"] == "not_vulnerable"


def test_should_skip_tests_whose_inputs_are_missing():
    res = _run(FakeLLMApp(), LLMTestConfig(chat=CHAT), with_b=False)
    assert set(res.skipped) == {"FK-LLM001", "FK-LLM004", "FK-LLM005", "FK-LLM006", "FK-LLM007"}
    assert list(_outcomes(res)) == ["FK-LLM003"]


def test_should_tag_leak_tests_info_exposure_and_callback_tests_ssrf():
    oob = FakeOOB()
    app = FakeLLMApp("fetch_urls", oob=oob)
    _run(app, _config(oob=oob))
    classes = {cls for _, cls in app.tags}
    assert {"info_exposure", "xss", "ssrf"} <= classes


def test_should_skip_when_baseline_fails():
    app = FakeLLMApp()

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
            a = IdentitySession(identity_from_auth_config("primary", {"bearer_token": "bad"}), client)
            return await run_llm_tests(_config(), a)
    res = asyncio.run(go())
    assert all(r.outcome == "skipped" for r in res.results)


def test_should_extract_reply_from_dotted_and_indexed_paths():
    doc = {"choices": [{"message": {"content": "hi"}}]}
    assert dig(doc, "choices.0.message.content") == "hi"
    assert dig(doc, "$.choices[0].message.content") == "hi"
    assert dig(doc, "choices.3.message") is None
