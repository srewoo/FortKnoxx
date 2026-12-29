"""Users, personal tokens, the audit trail, and what one tenant may see of another."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from tests.identity.support import ENV_ADMIN

ME = "/api/auth/me"


def _bearer(world, secret: str):
    return world.browser().get(ME, headers={"Authorization": f"Bearer {secret}"})


def _mint(browser, **body):
    return browser.post(
        "/api/me/tokens", json={"name": "ci", "role": "developer", "repo_ids": ["repo-3"], **body}
    )


def test_should_keep_one_tenants_users_from_anothers_admin(world):
    outsider = world.sign_in(sub="oscar", groups=["acme-admins"])
    world.sign_in(sub="alice", groups=["appsec"])
    alice = world.user("alice")["_id"]
    assert [u["id"] for u in outsider.get("/api/users").json()["data"]] == [world.user("oscar")["_id"]]
    assert outsider.patch(f"/api/users/{alice}", json={"disabled": True}).status_code == 404
    assert outsider.delete(f"/api/users/{alice}").status_code == 404
    assert world.user("alice")["disabled_at"] is None
    rows = outsider.get("/api/audit").json()["data"]
    assert rows and all(r["actor_id"] != alice for r in rows)
    assert outsider.get("/api/audit", params={"actor_id": alice}).json()["data"] == []


def test_should_keep_users_and_audit_from_developers_and_agents(world, monkeypatch):
    developer = world.sign_in(groups=["devs"])
    for path in ("/api/users", "/api/audit"):
        assert developer.get(path).status_code == 403
    from auth import api_auth

    monkeypatch.setenv("FORTKNOXX_PAT", "fk_pat_agent_0123456789abcdef")
    api_auth.configured_token_hashes.cache_clear()
    agent = {"Authorization": "Bearer fk_pat_agent_0123456789abcdef"}
    for path in ("/api/audit", "/api/users", "/api/me/tokens"):
        assert world.browser().get(path, headers=agent).status_code == 403, path


def test_should_disable_a_user_and_end_their_sessions_and_tokens_at_once(world):
    admin = world.sign_in(sub="root", groups=["appsec"])
    bob = world.sign_in(sub="bob", groups=["leads"])
    secret = _mint(bob, role="security_lead", repo_ids=[]).json()["token"]
    assert _bearer(world, secret).status_code == 200
    bob_id = world.user("bob")["_id"]
    assert admin.patch(f"/api/users/{bob_id}", json={"disabled": True}).status_code == 200
    assert bob.get(ME).status_code == 401 and _bearer(world, secret).status_code == 401
    assert admin.patch(f"/api/users/{bob_id}", json={"disabled": False}).status_code == 200
    assert _bearer(world, secret).status_code == 401  # revoked for good


def test_should_refuse_a_role_change_the_provider_would_undo(world):
    admin = world.sign_in()
    me = admin.get(ME).json()["user"]["id"]
    assert admin.patch(f"/api/users/{me}", json={"role": "auditor"}).status_code == 409
    assert admin.patch(f"/api/users/{me}", json={"repo_ids": ["repo-1"]}).status_code == 404
    assert admin.patch(f"/api/users/{me}", json={"tenant_id": "acme"}).status_code == 422


def test_should_not_let_the_last_admin_be_disabled_without_another_way_in(world, monkeypatch):
    admin = world.sign_in()
    me = admin.get(ME).json()["user"]["id"]
    monkeypatch.setenv("FORTKNOXX_ENV_TOKENS", "disabled")
    assert admin.patch(f"/api/users/{me}", json={"disabled": True}).status_code == 409
    assert admin.delete(f"/api/users/{me}").status_code == 409


def test_should_erase_the_person_but_keep_the_record(world):
    admin = world.sign_in(sub="root")
    world.sign_in(sub="bob", groups=["devs"], name="Bob", email="bob@acme.test")
    bob = world.user("bob")["_id"]
    assert admin.delete(f"/api/users/{bob}").status_code == 204
    row = world.user("bob")
    assert row["email"] is None and row["display_name"] is None and row["disabled_at"]
    assert "bob@acme.test" not in str(world.db.audit_log.docs)
    assert admin.get("/api/audit", params={"actor_id": bob}).json()["data"][0]["actor_label"] is None


def test_should_let_a_user_issue_only_what_they_hold(world):
    developer = world.sign_in(sub="dev", groups=["devs"])
    developer_id = world.user("dev")["_id"]
    world.user("dev")["repo_ids"] = ["repo-3"]
    assert _mint(developer).status_code == 201
    assert _mint(developer, role="auditor").status_code == 422  # auditor may export, a developer may not
    assert _mint(developer, role="admin", repo_ids=[]).status_code == 422
    assert _mint(developer, repo_ids=["repo-1"]).status_code == 404  # another tenant's repository
    assert _mint(developer, ttl_days=91).status_code == 422
    assert _mint(developer, kind="runner").status_code == 422
    listed = developer.get("/api/me/tokens").json()["data"]
    assert [t["user_id"] for t in listed] == [developer_id]


def test_should_keep_users_out_of_each_others_tokens(world):
    alice = world.sign_in(sub="alice", groups=["leads"])
    bob = world.sign_in(sub="bob", groups=["leads"])
    token = _mint(bob, role="security_lead", repo_ids=[]).json()
    assert alice.get("/api/me/tokens").json()["data"] == []
    assert alice.post(f"/api/me/tokens/{token['id']}/revoke").status_code == 404
    assert _bearer(world, token["token"]).status_code == 200
    assert bob.post(f"/api/me/tokens/{token['id']}/revoke").status_code == 200
    assert _bearer(world, token["token"]).status_code == 401


def test_should_not_let_a_token_issue_tokens(world):
    lead = world.sign_in(groups=["leads"])
    secret = _mint(lead, role="security_lead", repo_ids=[]).json()["token"]
    client = world.browser()
    headers = {"Authorization": f"Bearer {secret}"}
    assert client.get("/api/me/tokens", headers=headers).status_code == 403
    assert client.get("/api/me/tokens", headers={"Authorization": f"Bearer {ENV_ADMIN}"}).status_code == 403
    me = client.get(ME, headers=headers).json()
    assert not {"approval:create", "approval:revoke", "fix:open_pr"} & set(me["permissions"])


@pytest.mark.parametrize(
    "change",
    [
        {"role": "developer"},
        {"tenant_id": "acme"},
        {"last_login_at": datetime.now(UTC) - timedelta(days=31)},
        {"disabled_at": datetime.now(UTC)},
    ],
    ids=["demoted", "moved-tenant", "stale", "disabled"],
)
def test_should_stop_a_token_its_owner_could_no_longer_issue(world, change):
    lead = world.sign_in(groups=["leads"])
    secret = _mint(lead, role="security_lead", repo_ids=[]).json()["token"]
    world.db.users.docs[0].update(change)
    assert _bearer(world, secret).status_code == 401
    assert _bearer(world, secret).status_code == 401
    assert world.actions().count("token.refused_owner") == 1


def test_should_narrow_an_owned_token_to_the_repositories_the_owner_still_has(world):
    developer = world.sign_in(groups=["devs"])
    world.db.users.docs[0]["repo_ids"] = ["repo-3"]
    secret = _mint(developer).json()["token"]
    world.db.users.docs[0]["repo_ids"] = []
    assert _bearer(world, secret).json()["repo_ids"] == []


def test_should_page_the_audit_trail_and_name_the_actors(world):
    admin = world.sign_in()
    for n in range(3):
        admin.post("/api/tokens", json={"name": f"t{n}", "role": "admin"})
    first = admin.get("/api/audit", params={"limit": 2, "action": "token.created"}).json()
    rest = admin.get(
        "/api/audit", params={"limit": 2, "action": "token.created", "cursor": first["meta"]["next_cursor"]}
    ).json()
    ids = [r["id"] for r in first["data"] + rest["data"]]
    assert len(set(ids)) == 3 and rest["meta"]["next_cursor"] is None
    assert first["data"][0]["actor_label"] == "Alice"
    assert admin.get("/api/audit", params={"limit": 201}).status_code == 422
    assert admin.get("/api/audit", params={"cursor": "garbage"}).status_code == 422
    since = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    assert admin.get("/api/audit", params={"since": since}).json()["data"] == []


def test_should_not_let_an_admins_own_token_hand_out_access(world):
    """What it issued would have no owner, so it would keep working after the admin is disabled."""
    admin = world.sign_in(groups=["appsec"])
    assert admin.get(ME).json()["role"] == "admin"
    secret = _mint(admin, role="admin", repo_ids=[]).json()["token"]
    headers, client = {"Authorization": f"Bearer {secret}"}, world.browser()
    wanted = {"name": "x", "role": "admin", "ttl_days": 30}

    assert client.post("/api/tokens", json=wanted, headers=headers).status_code == 403
    me = admin.get(ME).json()["user"]["id"]
    assert client.patch(f"/api/users/{me}", json={"disabled": False}, headers=headers).status_code == 403
    assert admin.post("/api/tokens", json=wanted).status_code == 201
