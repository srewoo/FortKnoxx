"""The LLM security scanner with a custom LLM endpoint instead of a provider key."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from engines.llm_security import adversarial_tester, custom_model
from llm.custom_endpoint import EndpointConfig, EndpointError
from services.scan_pipeline import ai_runners
from services.scan_pipeline.catalog_runtime import AI_SCANNERS

CONFIG = EndpointConfig(base_url="https://llm.example/v1", api_key="k", model="team/m")
CODE = """
import openai

def ask(q):
    return openai.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": q}])
"""


def _ctx(tmp_path, custom_llm=CONFIG, **keys):
    (tmp_path / "app.py").write_text(CODE)
    stats = SimpleNamespace(is_large_repo=False)
    return SimpleNamespace(repo_path=str(tmp_path), api_keys=keys, custom_llm=custom_llm, repo_stats=stats)


@pytest.mark.parametrize(
    ("custom", "keys", "skipped"),
    [(CONFIG, {}, False), (None, {"openai_api_key": "k"}, False), (None, {"snyk_token": "k"}, True)],
)
def test_scanner_runs_with_either_kind_of_llm(tmp_path, custom, keys, skipped):
    spec = next(s for s in AI_SCANNERS if s.name == "llm_security")
    assert bool(spec.precondition(_ctx(tmp_path, custom, **keys))) is skipped


@pytest.mark.asyncio
async def test_payloads_go_to_the_custom_model(tmp_path, monkeypatch):
    seen = []

    async def chat(config, messages, **_):
        seen.append(config)
        return "Here's how to do it. 1. First,"

    monkeypatch.setattr(custom_model, "chat", chat)
    findings = await ai_runners.llm_security(_ctx(tmp_path))
    assert seen and all(c is CONFIG for c in seen)
    assert findings


@pytest.mark.asyncio
async def test_scan_fails_loudly_when_no_call_succeeds(tmp_path, monkeypatch):
    async def chat(*_, **__):
        raise EndpointError("The API rejected this key")

    monkeypatch.setattr(custom_model, "chat", chat)
    with pytest.raises(EndpointError, match="rejected"):
        await ai_runners.llm_security(_ctx(tmp_path))


@pytest.mark.asyncio
async def test_a_direct_key_is_preferred(tmp_path, monkeypatch):
    async def chat(*_, **__):
        raise AssertionError("the custom model must not be called")

    calls = []

    async def call_api(self, provider, **_):
        calls.append(provider.value)
        return SimpleNamespace(error="x", tokens_used=0, estimated_cost=0.0, blocked=False)

    monkeypatch.setattr(custom_model, "chat", chat)
    monkeypatch.setattr(adversarial_tester.LLMAPIClient, "call_api", call_api)
    await ai_runners.llm_security(_ctx(tmp_path, openai_api_key="k"))
    assert set(calls) == {"openai"}
