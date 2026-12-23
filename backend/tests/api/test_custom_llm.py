"""Listing models for, saving, reading and deleting the custom LLM endpoint."""

from __future__ import annotations

import pytest

from api import deps
from api.routes import custom_llm as routes
from llm.custom_endpoint import EndpointError

URL = "/api/settings/custom-llm"
CREDS = {"base_url": "https://llm.example/v1/", "api_key": "sk-secret-value-iqDw"}
BODY = {**CREDS, "model": "team/gpt"}


@pytest.fixture
def calls(monkeypatch):
    seen = []

    async def models(config):
        seen.append(config)
        if config.api_key == "wrong":
            raise EndpointError("The API rejected this key")
        return ["team/gpt", "team/other"]

    async def check(config):
        seen.append(config)
        if config.model == "nope":
            raise EndpointError("Nothing found")

    monkeypatch.setattr(routes, "list_models", models)
    monkeypatch.setattr(routes, "check_endpoint", check)
    return seen


def test_lists_models_without_saving(client, calls):
    assert client.post(f"{URL}/models", json=CREDS).json() == {"data": ["team/gpt", "team/other"]}
    assert calls[0].base_url == "https://llm.example/v1"
    assert not client.get(URL).json()["configured"]


def test_list_failure_gives_the_reason(client, calls):
    resp = client.post(f"{URL}/models", json={**CREDS, "api_key": "wrong"})
    assert resp.status_code == 400 and "rejected" in resp.json()["detail"]


def test_saves_after_check_and_shows_only_a_key_hint(client, calls):
    resp = client.put(URL, json=BODY)
    assert resp.status_code == 200
    saved = client.get(URL)
    assert saved.json() == {
        "configured": True,
        "base_url": "https://llm.example/v1",
        "model": "team/gpt",
        "key_hint": "…iqDw",
    }
    providers = client.get("/api/ai/providers")
    assert providers.json()["data"] == [{"provider": "custom", "label": "Custom API", "model": "team/gpt"}]
    assert "sk-secret" not in resp.text + saved.text + providers.text
    assert "llm.example" not in providers.text


def test_failed_check_saves_nothing(client, calls):
    assert client.put(URL, json={**BODY, "model": "nope"}).status_code == 400
    assert not client.get(URL).json()["configured"]


def test_saved_key_is_reused_only_for_the_same_url(client, calls):
    client.put(URL, json=BODY)
    assert client.post(f"{URL}/models", json={"base_url": CREDS["base_url"]}).status_code == 200
    assert client.put(URL, json={"base_url": CREDS["base_url"], "model": "team/other"}).status_code == 200
    assert calls[-1].api_key == CREDS["api_key"]
    before = len(calls)
    moved = {"base_url": "https://attacker.example/v1"}
    assert client.post(f"{URL}/models", json=moved).status_code == 400
    assert client.put(URL, json={**moved, "model": "x"}).status_code == 400
    assert len(calls) == before, "the saved key never went to the new host"


@pytest.mark.parametrize(
    "change", [{"model": ""}, {"model": "a b"}, {"api_key": "a\nb"}, {"base_url": ""}, {"x": 1}]
)
def test_malformed_input_is_rejected(client, calls, change):
    assert client.put(URL, json={**BODY, **change}).status_code == 422
    assert calls == []


def test_delete(client, calls):
    client.put(URL, json=BODY)
    assert client.delete(URL).status_code == 204
    assert not client.get(URL).json()["configured"]
    assert client.get("/api/ai/providers").json()["data"] == []


def test_reports_which_providers_can_be_used(client, monkeypatch):
    class Orchestrator:
        async def get_available_providers(self):
            return {"anthropic": False, "custom": True}

    monkeypatch.setattr(deps.state, "llm_orchestrator", Orchestrator())
    assert client.get("/api/ai/providers").json()["available"] == ["custom"]
