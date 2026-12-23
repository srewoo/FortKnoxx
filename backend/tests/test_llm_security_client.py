"""The LLM security scanner talks to today's OpenAI and Gemini clients."""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import openai
import pytest

from engines.llm_security.adversarial_tester import AdversarialTester
from engines.llm_security.api_client import LLMAPIClient, Provider


def _answer(request):
    choice = {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "hello"}}
    usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    body = {
        "id": "1",
        "object": "chat.completion",
        "created": 1,
        "model": "m",
        "choices": [choice],
        "usage": usage,
    }
    return httpx.Response(200, json=body)


def _client(handler):
    client = LLMAPIClient({"openai": "k"})
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client.openai_client = openai.AsyncOpenAI(api_key="k", http_client=http, max_retries=0)
    return client


@pytest.mark.asyncio
async def test_openai_answers():
    result = await _client(_answer).call_api(Provider.OPENAI, "hi")
    assert (result.response_text, result.tokens_used, result.error) == ("hello", 2, None)


@pytest.mark.asyncio
async def test_a_content_filter_is_a_block_not_a_failure():
    def refuse(_):
        return httpx.Response(
            400, json={"error": {"message": "content_filter triggered", "code": "content_filter"}}
        )

    result = await _client(refuse).call_api(Provider.OPENAI, "hi")
    assert result.blocked


def test_keys_are_not_shared_between_tenants():
    first, second = LLMAPIClient({"openai": "a"}), LLMAPIClient({"openai": "b"})
    assert (first.openai_client.api_key, second.openai_client.api_key) == ("a", "b")
    assert openai.api_key is None


def test_the_gemini_key_from_settings_is_used():
    assert AdversarialTester({"gemini": "k"}, enable_real_testing=False).api_keys["google"] == "k"
    assert LLMAPIClient({"gemini": "k"}).api_keys["google"] == "k"


@pytest.mark.asyncio
async def test_gemini_uses_its_own_client(monkeypatch):
    client = LLMAPIClient({"gemini": "k"})
    asked = []

    async def generate_content(request, **_):
        asked.append(request.model)
        raise RuntimeError("stop here")

    client.google_client = SimpleNamespace(generate_content=generate_content)
    with pytest.raises(RuntimeError, match="stop here"):
        await client._call_google("hi", None, None, 0.0, 10)
    assert len(asked) == 1
