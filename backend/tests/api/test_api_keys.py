"""API keys are checked with the provider before they are stored."""

from __future__ import annotations

import httpx
import pytest

from services import credential_checks


@pytest.fixture
def provider(monkeypatch):
    """Fake providers: any key containing "bad" is rejected the way each one does it."""
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        sent = " ".join(request.headers.values())
        if "down" in sent:
            raise httpx.ConnectError("no route")
        if "limited" in sent:
            return httpx.Response(429)
        if "scoped" in sent:
            return httpx.Response(403, json={"error": {"message": "Missing scopes: api.model.read"}})
        if "bad" in sent:
            if "googleapis" in request.url.host:
                return httpx.Response(400, json={"error": {"details": [{"reason": "API_KEY_INVALID"}]}})
            return httpx.Response(401)
        return httpx.Response(200, json={})

    monkeypatch.setattr(
        credential_checks, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handle))
    )
    return seen


def _post(client, **keys):
    return client.post("/api/settings/api-keys", json=keys)


def test_valid_keys_are_saved_and_masked(client, provider):
    resp = _post(client, openai_api_key="  sk-secret-1234567890\n", gemini_api_key="AIza-ok-123456")
    assert resp.status_code == 200 and "updated" in resp.json()
    keys = client.get("/api/settings/api-keys").json()["keys"]
    assert keys["openai_api_key"] == "sk-secre…", "trimmed and masked"
    assert {r.url.host for r in provider} == {"api.openai.com", "generativelanguage.googleapis.com"}


@pytest.mark.parametrize("name", ["openai_api_key", "anthropic_api_key", "gemini_api_key", "github_token"])
def test_a_rejected_key_blocks_the_whole_save(client, provider, name):
    other = "openai_api_key" if name != "openai_api_key" else "github_token"
    resp = _post(client, **{name: "bad-key", other: "good-key"})
    assert resp.status_code == 400
    assert list(resp.json()["detail"]["errors"]) == [name]
    assert "bad-key" not in resp.text
    assert client.get("/api/settings/api-keys").json()["keys"] == {}


@pytest.mark.parametrize("key", ["down-key", "limited-key", "has space", "ключ", "   "])
def test_an_unverifiable_key_is_not_saved(client, provider, key):
    assert _post(client, openai_api_key=key).status_code == 400
    assert client.get("/api/settings/api-keys").json()["keys"] == {}


def test_restricted_openai_key_is_accepted(client, provider):
    assert _post(client, openai_api_key="sk-scoped").status_code == 200


def test_delete_and_snyk_make_no_provider_call(client, provider):
    assert _post(client, openai_api_key="", snyk_token="anything").status_code == 200
    assert provider == []


def test_verify_reports_each_saved_key(client, provider, monkeypatch):
    _post(client, openai_api_key="sk-fine", github_token="ghp_ok", snyk_token="s")

    async def reject(name, value):
        if name == "github_token":
            raise credential_checks.CredentialError("GitHub rejected this key")

    monkeypatch.setattr(credential_checks, "check_key", reject)
    results = client.post("/api/settings/api-keys/verify").json()["results"]
    assert results == {"openai_api_key": None, "github_token": "GitHub rejected this key"}
