"""The custom LLM endpoint: request shape, error messages, SSRF guard, orchestrator routing."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from llm import custom_endpoint
from llm.custom_endpoint import (
    EndpointConfig,
    EndpointError,
    chat,
    check_endpoint,
    guard_base_url,
    list_models,
    normalise_base_url,
)
from llm.orchestrator import LLMOrchestrator
from settings.custom_endpoint import load_endpoint, save_endpoint

OK = {"choices": [{"message": {"content": "OK"}}]}
MESSAGES = [{"role": "user", "content": "hi"}]


def _config(**kw):
    return EndpointConfig(**{"base_url": "https://gw.example/v1", "model": "a/b", "api_key": "k-1", **kw})


def _client(*responses, seen=None):
    queue = list(responses)

    def handle(request):
        if seen is not None:
            seen.append(request)
        return queue.pop(0)

    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


@pytest.fixture
def open_guard(monkeypatch):
    monkeypatch.setattr(custom_endpoint, "guard_base_url", lambda url: None)


PORTKEY = "https://api.portkey.ai/v1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("base_url", "header", "value"),
    [("https://gw.example/v1", "authorization", "Bearer k-1"), (PORTKEY, "x-portkey-api-key", "k-1")],
)
async def test_request_shape(open_guard, base_url, header, value):
    seen = []
    client = _client(httpx.Response(200, json=OK), seen=seen)
    assert await chat(_config(base_url=base_url), MESSAGES, max_tokens=5, client=client) == "OK"
    assert str(seen[0].url) == f"{base_url}/chat/completions"
    assert seen[0].headers[header] == value
    assert ("authorization" in seen[0].headers) == (header == "authorization")
    assert json.loads(seen[0].content)["model"] == "a/b"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("base_url", "path"),
    [("https://gw.example/v1", "/v1/models"), ("https://openrouter.ai/api/v1", "/api/v1/models/user")],
)
async def test_list_models(open_guard, base_url, path):
    seen = []
    body = {"data": [{"id": "b"}, {"id": "A"}, {"id": "b"}, {"id": None}]}
    client = _client(httpx.Response(200, json=body), seen=seen)
    assert await list_models(_config(base_url=base_url), client) == ["A", "b"]
    assert seen[0].method == "GET" and seen[0].url.path == path


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(401), "rejected this key"),
        (httpx.Response(200, text="<html>"), "web page"),
        (httpx.Response(200, json={"ok": True}), "not a model list"),
        (httpx.Response(200, json={"error": "bad plan"}), "bad plan"),
    ],
)
async def test_list_models_failures(open_guard, response, expected):
    with pytest.raises(EndpointError, match=expected):
        await list_models(_config(), _client(response))


@pytest.mark.asyncio
async def test_list_models_follows_pages(open_guard):
    seen = []
    pages = [{"total": 3, "data": [{"id": "a"}, {"id": "b"}]}, {"total": 3, "data": [{"id": "c"}]}]
    client = _client(*(httpx.Response(200, json=p) for p in pages), seen=seen)
    assert await list_models(_config(), client) == ["a", "b", "c"]
    assert seen[1].url.params["offset"] == "2"


@pytest.mark.asyncio
async def test_list_models_stops_when_the_offset_is_ignored(open_guard):
    seen = []
    page = {"total": 9, "data": [{"id": "a"}]}
    client = _client(*(httpx.Response(200, json=page) for _ in range(5)), seen=seen)
    assert await list_models(_config(), client) == ["a"]
    assert len(seen) == 2


@pytest.mark.asyncio
async def test_list_models_applies_the_ssrf_guard(monkeypatch):
    monkeypatch.delenv(custom_endpoint.ALLOW_PRIVATE_ENV, raising=False)
    with pytest.raises(EndpointError, match="private address"):
        await list_models(_config(base_url="https://10.0.0.5/v1"), _client())


@pytest.mark.asyncio
async def test_adapts_to_reasoning_models(open_guard):
    seen = []
    client = _client(
        httpx.Response(400, json={"error": {"message": "Use 'max_completion_tokens' instead"}}),
        httpx.Response(400, json={"error": {"message": "Unsupported value: 'temperature'"}}),
        httpx.Response(200, json=OK),
        seen=seen,
    )
    assert await chat(_config(), MESSAGES, max_tokens=9, temperature=0.3, client=client) == "OK"
    final = json.loads(seen[-1].content)
    assert final["max_completion_tokens"] == 9
    assert "max_tokens" not in final and "temperature" not in final


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (
            httpx.Response(401, json={"error": {"message": "bad key k-1"}}),
            r"rejected this key: bad key \*\*\*",
        ),
        (httpx.Response(402), "no credit"),
        (httpx.Response(404), "Nothing found"),
        (httpx.Response(302, headers={"location": "http://169.254.169.254/"}), "redirected"),
        (httpx.Response(200, text="<html>"), "web page"),
        (httpx.Response(200, json={"error": {"message": "upstream down"}}), "upstream down"),
        (httpx.Response(400, json={"error": "max_completion_tokens temperature"}), None),
    ],
)
async def test_failures_raise_clear_errors(open_guard, response, expected):
    with pytest.raises(EndpointError, match=expected):
        # Two copies: the last case retries once, then must give up.
        await check_endpoint(_config(), client=_client(response, response))


@pytest.mark.parametrize(
    "url", ["https://127.0.0.1/v1", "https://10.0.0.5/v1", "https://169.254.169.254/v1", "http://8.8.8.8/v1"]
)
def test_guard_blocks_private_and_plain_http_by_default(monkeypatch, url):
    monkeypatch.delenv(custom_endpoint.ALLOW_PRIVATE_ENV, raising=False)
    with pytest.raises(EndpointError, match=custom_endpoint.ALLOW_PRIVATE_ENV):
        guard_base_url(url)


def test_guard_opt_in_allows_local_but_never_metadata(monkeypatch):
    monkeypatch.setenv(custom_endpoint.ALLOW_PRIVATE_ENV, "true")
    guard_base_url("http://127.0.0.1:4000/v1")
    guard_base_url("http://10.0.0.5:4000")
    for url in ("http://169.254.169.254", "http://[::ffff:169.254.169.254]", "http://0.0.0.0:4000"):
        with pytest.raises(EndpointError, match="blocked"):
            guard_base_url(url)


def test_normalise_base_url():
    assert normalise_base_url(" https://x.io/v1/chat/completions/ ") == "https://x.io/v1"
    for bad in ("ftp://x.io", "x.io/v1", "https://u:p@x.io", "https://x.io?a=1", "https://x.io:abc"):
        with pytest.raises(EndpointError):
            normalise_base_url(bad)


class _Manager:
    def __init__(self):
        self.store = {}

    async def get_setting(self, category, key, default=None):
        return self.store.get(key, default)

    async def set_setting(self, category, key, value, encrypt=True, updated_by=None):
        assert encrypt
        self.store[key] = value

    async def get_api_keys(self):
        return {}


@pytest.mark.asyncio
async def test_orchestrator_uses_the_saved_endpoint_and_model(open_guard, monkeypatch):
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    manager = _Manager()
    await save_endpoint(manager, _config(model="@team/gpt"))
    assert await load_endpoint(manager) == _config(model="@team/gpt")
    seen = []

    async def fake_chat(config, messages, **kw):
        seen.append((config.model, messages[0]["role"]))
        return "fixed"

    monkeypatch.setattr(custom_endpoint, "chat", fake_chat)
    orch = LLMOrchestrator(settings_manager=manager)
    assert await orch.default_provider() == "custom"
    assert await orch.generate_completion("Custom", "gpt-5", MESSAGES, system_message="s") == "fixed"
    assert seen == [("@team/gpt", "system")]
    with pytest.raises(ValueError, match="not configured"):
        await LLMOrchestrator(settings_manager=_Manager()).generate_completion("custom", None, MESSAGES)


def test_key_is_not_in_repr():
    assert "k-1" not in repr(_config())


@pytest.mark.asyncio
@pytest.mark.parametrize(("saved", "expected"), [(True, "custom"), (False, "openai")])
async def test_legacy_key_never_beats_a_saved_endpoint(monkeypatch, saved, expected):
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    class _Legacy:
        async def find_one(self, *_):
            return {"type": "api_keys", "openai_key": "old"}

    manager = _Manager()
    if saved:
        await save_endpoint(manager, _config())
    orch = LLMOrchestrator(db=SimpleNamespace(settings=_Legacy()), settings_manager=manager)
    assert await orch.default_provider() == expected
