from __future__ import annotations

from conftest import TOKEN, auth, new_payload, register


def test_should_reject_session_creation_when_token_missing_or_wrong(client):
    assert client.post("/v1/sessions").status_code == 401
    assert client.post("/v1/sessions", headers=auth("nope")).status_code == 401
    assert client.post("/v1/sessions", headers={"Authorization": "Basic abc"}).status_code == 401


def test_should_accept_any_configured_registration_token(client):
    assert client.post("/v1/sessions", headers=auth(TOKEN)).status_code == 200
    assert client.post("/v1/sessions", headers=auth("reg-token-2")).status_code == 200


def test_should_deny_all_when_no_tokens_configured(make_client):
    c = make_client(registration_tokens=())
    assert c.post("/v1/sessions", headers=auth("")).status_code == 401
    assert c.post("/v1/sessions", headers=auth(TOKEN)).status_code == 401


def test_should_require_session_secret_for_payloads_and_polling(client):
    s = register(client)
    sid = s["session_id"]
    for method, path in (("post", "payloads"), ("get", "interactions")):
        url = f"/v1/sessions/{sid}/{path}"
        assert getattr(client, method)(url).status_code == 401
        assert getattr(client, method)(url, headers=auth("wrong")).status_code == 401
        # the registration token is not a session secret
        assert getattr(client, method)(url, headers=auth(TOKEN)).status_code == 401
    assert client.delete(f"/v1/sessions/{sid}", headers=auth("wrong")).status_code == 401


def test_should_not_reveal_whether_session_exists(client):
    a = client.get("/v1/sessions/unknown/interactions", headers=auth("x"))
    s = register(client)
    b = client.get(f"/v1/sessions/{s['session_id']}/interactions", headers=auth("x"))
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_should_isolate_sessions_from_each_other(client):
    s1, s2 = register(client), register(client)
    cid = new_payload(client, s1)["cid"]
    client.get(f"/i/{cid}")
    r = client.get(f"/v1/sessions/{s1['session_id']}/interactions", headers=auth(s2["secret"]))
    assert r.status_code == 401


def test_should_purge_session_on_delete(client):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    assert client.delete(f"/v1/sessions/{s['session_id']}", headers=auth(s["secret"])).status_code == 204
    r = client.get(f"/v1/sessions/{s['session_id']}/interactions", headers=auth(s["secret"]))
    assert r.status_code == 401
    client.get(f"/i/{cid}")  # cid no longer belongs to a live session; must not error
    assert client.get("/healthz").json() == {"status": "ok"}


def test_should_serve_healthz_without_auth(client):
    assert client.get("/healthz").status_code == 200
