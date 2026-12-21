from __future__ import annotations

from conftest import TOKEN, auth, new_payload, poll, register
from fortknoxx_oob.ratelimit import TokenBucketLimiter


def test_should_expire_session_and_interactions_with_clock(client, clock):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    client.get(f"/i/{cid}")
    assert len(poll(client, s)) == 1
    clock.advance(3601)
    r = client.get(f"/v1/sessions/{s['session_id']}/interactions", headers=auth(s["secret"]))
    assert r.status_code == 401
    assert client.get(f"/i/{cid}").status_code == 200  # still the fixed response


def test_should_expire_interactions_before_session_when_ttl_shorter(make_client, clock):
    c = make_client(interaction_ttl_s=60)
    s = register(c)
    cid = new_payload(c, s)["cid"]
    c.get(f"/i/{cid}")
    clock.advance(61)
    assert poll(c, s) == []
    c.get(f"/i/{cid}")
    assert len(poll(c, s)) == 1


def test_should_clamp_requested_ttl_to_max(client, clock):
    s = register(client, ttl_seconds=10**9)
    assert s["expires_at"] - clock.now == 24 * 3600
    short = register(client, ttl_seconds=30)
    assert short["expires_at"] - clock.now == 30


def test_should_default_ttl_to_one_hour(client, clock):
    assert register(client)["expires_at"] - clock.now == 3600


def test_should_reject_invalid_ttl(client):
    r = client.post("/v1/sessions", headers=auth(TOKEN), json={"ttl_seconds": 0})
    assert r.status_code == 422


def test_should_purge_expired_data_on_timer_path(client, clock):
    app = client.app
    s = register(client)
    new_payload(client, s)
    clock.advance(7200)
    import asyncio

    removed = asyncio.run(app.state.oob.storage.purge_expired())
    assert removed == 1


def test_should_cap_sessions_and_free_slots_after_expiry(make_client, clock):
    c = make_client(max_sessions=2)
    register(c)
    register(c)
    assert c.post("/v1/sessions", headers=auth(TOKEN)).status_code == 503
    clock.advance(3601)
    assert c.post("/v1/sessions", headers=auth(TOKEN)).status_code == 200


def test_should_cap_payloads_per_session(make_client):
    c = make_client(max_payloads_per_session=2)
    s = register(c)
    new_payload(c, s)
    new_payload(c, s)
    r = c.post(f"/v1/sessions/{s['session_id']}/payloads", headers=auth(s["secret"]))
    assert r.status_code == 429


def test_should_cap_interactions_per_session_dropping_oldest(make_client):
    c = make_client(max_interactions_per_session=3)
    s = register(c)
    cid = new_payload(c, s)["cid"]
    for n in range(5):
        c.post(f"/i/{cid}", content=str(n).encode())
    bodies = [h["body"] for h in poll(c, s)]
    assert bodies == ["2", "3", "4"]


def test_should_rate_limit_recording_per_cid_but_keep_responding(make_client):
    c = make_client(cid_rate_per_s=0.0, cid_burst=3)
    s = register(c)
    cid = new_payload(c, s)["cid"]
    codes = [c.get(f"/i/{cid}").status_code for _ in range(10)]
    assert codes == [200] * 10
    assert len(poll(c, s)) == 3


def test_should_rate_limit_recording_per_source_ip(make_client):
    c = make_client(ip_rate_per_s=0.0, ip_burst=2)
    s = register(c)
    a, b = new_payload(c, s)["cid"], new_payload(c, s)["cid"]
    for cid in (a, b, a, b):
        assert c.get(f"/i/{cid}").status_code == 200
    assert len(poll(c, s)) == 2


def test_token_bucket_should_refill_over_time():
    now = [0.0]
    lim = TokenBucketLimiter(rate_per_s=1.0, burst=2, clock=lambda: now[0])
    assert [lim.allow("k") for _ in range(3)] == [True, True, False]
    now[0] += 1.0
    assert lim.allow("k") is True
    assert lim.allow("k") is False


def test_token_bucket_should_bound_key_table():
    now = [0.0]
    lim = TokenBucketLimiter(rate_per_s=0.0, burst=1, clock=lambda: now[0], max_keys=5)
    for n in range(50):
        lim.allow(f"k{n}")
    assert len(lim._buckets) <= 5
