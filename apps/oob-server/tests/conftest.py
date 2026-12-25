from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from fortknoxx_oob.app import create_app
from fortknoxx_oob.config import Settings

TOKEN = "reg-token-1"


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_settings(**overrides) -> Settings:
    base = {
        "registration_tokens": (TOKEN, "reg-token-2"),
        "public_base": "http://oob.test",
        "domain": "oob.example.com",
        "cid_rate_per_s": 1000.0,
        "cid_burst": 1000,
        "ip_rate_per_s": 1000.0,
        "ip_burst": 1000,
    }
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_client(clock):
    def _make(**overrides) -> TestClient:
        return TestClient(create_app(make_settings(**overrides), clock=clock))

    return _make


@pytest.fixture
def client(make_client) -> TestClient:
    return make_client()


@pytest.fixture
def server():
    """The app with its DNS listener up on a free loopback port."""
    from dns_support import running  # imported here: it needs dnspython, the other tests do not

    with running() as srv:
        yield srv


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def register(client: TestClient, **body) -> dict:
    resp = client.post("/v1/sessions", headers=auth(TOKEN), json=body or None)
    assert resp.status_code == 200, resp.text
    return resp.json()


def new_payload(client: TestClient, session: dict) -> dict:
    resp = client.post(f"/v1/sessions/{session['session_id']}/payloads", headers=auth(session["secret"]))
    assert resp.status_code == 200, resp.text
    return resp.json()


def poll(client: TestClient, session: dict, cid: str | None = None) -> list[dict]:
    params = {"cid": cid} if cid else {}
    resp = client.get(
        f"/v1/sessions/{session['session_id']}/interactions", headers=auth(session["secret"]), params=params
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["interactions"]
