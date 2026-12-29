"""A live scan logs in the saved test users, and says so when it can't."""

from __future__ import annotations

import httpx
import pytest

from api.routes import live_scans as scan_routes
from auth.models import UserRole
from engines.api_testing.credential_store import FernetCipher
from engines.api_testing.http import build_client
from engines.api_testing.identities import identity_from_auth_config
from engines.api_testing.identity_store import create_identity
from secrets_vault.encryption import EncryptionService
from services import live_identities
from tests.api.memdb import MemDB
from tests.api.tenancy_support import issue as _issue
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

REPO = {"id": "repo-1", "allow_private_dast": True}
BASE = "http://10.0.0.5"


@pytest.fixture(autouse=True)
def cipher(monkeypatch):
    lasting = FernetCipher(EncryptionService(EncryptionService.generate_key()))
    monkeypatch.setattr(live_identities, "FernetCipher", lambda: lasting)

    def app(request: httpx.Request) -> httpx.Response:
        is_known = b'"pw"' in request.content
        name = request.content.decode().split('"email":')[1].split('"')[1]
        return httpx.Response(200 if is_known else 401, json={"token": f"token-of-{name}"})

    monkeypatch.setattr(
        live_identities, "build_client", lambda policy: build_client(policy, inner=httpx.MockTransport(app))
    )
    return lasting


async def _save(db, cipher, name, role="user", password="pw"):
    recipe = {"kind": "json_login", "login_url": f"{BASE}/login", "username": name, "password": password}
    await create_identity(
        db, "repo-1", name=name, role=role, user_id=f"id-{name}", recipe=recipe, cipher=cipher
    )


@pytest.mark.asyncio
async def test_two_users_and_an_admin_are_logged_in(cipher):
    db = MemDB()
    for name, role in (("root", "admin"), ("ann", "user"), ("bob", "user"), ("eve", "user")):
        await _save(db, cipher, name, role)
    configs = await live_identities.log_in(db, REPO, BASE)
    assert {k: (c["bearer_token"], c["user_id"]) for k, c in configs.items()} == {
        "primary": ("token-of-ann", "id-ann"),
        "secondary": ("token-of-bob", "id-bob"),
        "admin": ("token-of-root", "id-root"),
    }
    again = identity_from_auth_config("primary", configs["primary"])
    assert (again.name, again.role) == ("primary", "user") and again.recipe  # can log in again mid-scan


@pytest.mark.asyncio
async def test_what_is_wrong_is_named(cipher):
    db = MemDB()
    await _save(db, cipher, "ann")
    with pytest.raises(live_identities.LiveIdentityError, match="two test users"):
        await live_identities.log_in(db, REPO, BASE)
    await _save(db, cipher, "bob", password="old-password")
    with pytest.raises(live_identities.LiveIdentityError, match="bob could not log in.*401") as error:
        await live_identities.log_in(db, REPO, BASE)
    assert "old-password" not in str(error.value)


def test_the_scan_is_queued_and_stores_nothing_secret(client, db, monkeypatch):
    """Saved test users: the route checks they can log in, then queues the scan without their tokens."""
    ran = []

    async def run(_db, **kwargs):
        ran.append(kwargs)

    async def log_in(_db, repo, base, **_):
        return {"primary": {"bearer_token": "t1"}, "secondary": {"bearer_token": "t2"}}

    monkeypatch.setattr("services.live_jobs.run_dast_scan", run)
    monkeypatch.setattr(scan_routes, "log_in", log_in)
    db.repositories.docs[0].update(target_url=BASE, allow_private_dast=True, target_environment="staging")
    lead = _issue(db, "acme", UserRole.SECURITY_LEAD)
    body = {"use_saved_identities": True, "allow_private": True, "enable_access_suite": True}
    assert client.post("/api/scans/repo-1/dast", headers=lead, json=body).status_code == 200
    job = db.scans.docs[-1]["job"]
    assert (job["kind"], job["saved_identities"], job["options"]["enable_access_suite"]) == (
        "live",
        True,
        True,
    )
    assert ran == [] and "t1" not in str(db.scans.docs)  # a worker runs it; no token is stored

    async def refuse(*_, **__):
        raise live_identities.LiveIdentityError("Test user bob could not log in: HTTP 401")

    monkeypatch.setattr(scan_routes, "log_in", refuse)
    count = len(db.scans.docs)
    answer = client.post("/api/scans/repo-1/dast", headers=lead, json=body)
    assert answer.status_code == 409 and "bob" in answer.json()["detail"]
    assert len(db.scans.docs) == count


def test_a_live_scan_does_not_replace_the_repositorys_numbers(client, db):
    common = {"tenant_id": "acme", "repo_id": "repo-1", "status": "completed"}
    db.scans.docs[0].update(vulnerabilities_count=9, scan_type=None)
    db.scans.docs.append(
        {**common, "id": "live", "scan_type": "dast", "started_at": "2027", "vulnerabilities_count": 1}
    )
    lead = _issue(db, "acme", UserRole.SECURITY_LEAD)
    listed = {r["id"]: r for r in client.get("/api/repositories", headers=lead).json()}
    assert listed["repo-1"]["vulnerabilities_count"] == 9


def test_details_a_live_check_stored_do_not_hide_the_results(client, db):
    db.vulnerabilities.docs[0]["evidence"] = {"detector": "jwt", "location": "$.token"}
    lead = _issue(db, "acme", UserRole.SECURITY_LEAD)
    (finding,) = client.get("/api/vulnerabilities/scan-1", headers=lead).json()
    assert (
        finding["evidence"] == "detector: jwt, location: $.token" and finding["evidence_level"] == "matched"
    )


def test_should_compare_two_users_of_the_same_role_and_tenant():
    from engines.api_testing.identities import Identity
    from services.live_identities import LiveIdentityError, choose

    people = [
        Identity("sam", role="support"),
        Identity("alice", role="user", app_tenant="a"),
        Identity("zed", role="user", app_tenant="b"),
        Identity("bob", role="user", app_tenant="a"),
    ]
    chosen = choose(people)
    assert (chosen["primary"].name, chosen["secondary"].name) == ("alice", "bob")
    try:
        choose(people[:3])
    except LiveIdentityError as exc:
        assert "same role" in str(exc)
    else:
        raise AssertionError("three users who are not peers were accepted")


def test_should_carry_the_saved_role_and_tenant_into_the_scan():
    from engines.api_testing.identities import Identity, identity_from_auth_config

    saved = Identity("sam", role="support", app_tenant="acme")
    seat = identity_from_auth_config("secondary", {"identity": saved})
    assert (seat.name, seat.role) == ("secondary", "user")  # its part in the scan, as before
    assert (seat.declared_role, seat.app_tenant, seat.label) == ("support", "acme", "sam")
