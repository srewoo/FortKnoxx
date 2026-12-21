from __future__ import annotations

import re

from conftest import new_payload, poll, register


def test_should_issue_cid_with_128_bits_and_urls(client):
    s = register(client)
    p = new_payload(client, s)
    assert re.fullmatch(r"[a-f0-9]{32}", p["cid"])
    assert p["url"] == f"http://oob.test/i/{p['cid']}"
    assert p["hostname"] == f"{p['cid']}.oob.example.com"
    assert new_payload(client, s)["cid"] != p["cid"]


def test_should_omit_hostname_when_domain_unset(make_client):
    c = make_client(domain=None)
    assert new_payload(c, register(c))["hostname"] is None


def test_should_record_interaction_for_known_cid(client):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    r = client.post(f"/i/{cid}/a/b?x=1", content=b"hello", headers={"User-Agent": "probe/1"})
    assert r.status_code == 200
    (hit,) = poll(client, s, cid)
    assert hit["method"] == "POST"
    assert hit["path"] == f"/i/{cid}/a/b?x=1"
    assert hit["body"] == "hello"
    assert hit["headers"]["user-agent"] == "probe/1"
    assert hit["via"] == "path"
    assert len(hit["body_sha256"]) == 64


def test_should_return_identical_response_for_unknown_cid_and_record_nothing(client):
    s = register(client)
    known = new_payload(client, s)["cid"]
    unknown = "0" * 32
    r_known = client.get(f"/i/{known}")
    r_unknown = client.get(f"/i/{unknown}")
    r_garbage = client.get("/i/not-a-cid")
    assert (r_known.status_code, r_known.text) == (r_unknown.status_code, r_unknown.text)
    assert (r_garbage.status_code, r_garbage.text) == (r_known.status_code, r_known.text)
    assert r_known.headers["content-type"] == r_unknown.headers["content-type"]
    assert [h["cid"] for h in poll(client, s)] == [known]  # only the known cid recorded


def test_should_mask_authorization_and_cookie_values(client):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    client.get(f"/i/{cid}", headers={"Authorization": "Bearer topsecret", "Cookie": "sid=abc123",
                                     "X-Unlisted": "dropme"})
    (hit,) = poll(client, s, cid)
    assert hit["headers"]["authorization"] == "***"
    assert hit["headers"]["cookie"] == "***"
    assert "x-unlisted" not in hit["headers"]
    assert "topsecret" not in str(hit) and "abc123" not in str(hit)


def test_should_truncate_body_to_cap(make_client):
    c = make_client(max_body_bytes=16)
    s = register(c)
    cid = new_payload(c, s)["cid"]
    c.post(f"/i/{cid}", content=b"A" * 5000)
    (hit,) = poll(c, s, cid)
    assert hit["body"] == "A" * 16
    assert hit["body_truncated"] is True


def test_should_support_every_method_and_nested_paths(client):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    for method in ("GET", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
        assert client.request(method, f"/i/{cid}/deep/er").status_code == 200
    assert len(poll(client, s, cid)) == 6


def test_should_record_host_header_hits_when_domain_configured(client):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    r = client.get("/anything?q=1", headers={"Host": f"{cid}.oob.example.com"})
    assert r.status_code == 200
    (hit,) = poll(client, s, cid)
    assert hit["via"] == "host"
    assert hit["path"] == "/anything?q=1"


def test_should_ignore_host_hits_for_other_domains_or_when_unset(make_client):
    c = make_client(domain=None)
    s = register(c)
    cid = new_payload(c, s)["cid"]
    c.get("/x", headers={"Host": f"{cid}.oob.example.com"})
    assert poll(c, s, cid) == []
    c2 = make_client()
    s2 = register(c2)
    cid2 = new_payload(c2, s2)["cid"]
    c2.get("/x", headers={"Host": f"{cid2}.evil.example.org"})
    assert poll(c2, s2, cid2) == []


def test_should_not_let_host_header_shadow_api_routes(client):
    s = register(client)
    cid = new_payload(client, s)["cid"]
    r = client.post("/v1/sessions", headers={"Host": f"{cid}.oob.example.com"})
    assert r.status_code == 401  # reached the real handler, not the capture path
    assert poll(client, s, cid) == []


def test_should_filter_interactions_by_cid(client):
    s = register(client)
    a, b = new_payload(client, s)["cid"], new_payload(client, s)["cid"]
    client.get(f"/i/{a}")
    client.get(f"/i/{b}")
    client.get(f"/i/{b}")
    assert len(poll(client, s, a)) == 1
    assert len(poll(client, s, b)) == 2
    assert len(poll(client, s)) == 3
    assert poll(client, s, "f" * 32) == []
    assert len(poll(client, s, a)) == 1  # polling keeps interactions
