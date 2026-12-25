"""Fix-and-retest loop (task 4.8): close on fix, keep open while flawed, inconclusive on a broken baseline."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import httpx
import pytest
from cryptography.fernet import Fernet

from engines.api_testing import identity_store
from engines.api_testing.credential_store import FernetCipher
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.proof import run_proof
from engines.api_testing.proofs_owner import forged_owner_proof
from engines.api_testing.proofs_read import cross_user_read_proof
from engines.api_testing.proofs_write import cross_user_update_proof
from engines.api_testing.retest import (
    RetestError,
    parse_record,
    register_retest,
    registered_kinds,
    retest_record_from_finding,
)
from services.approvals import build_approval
from services.retest import retest_after_merge, retest_findings
from tests.api.memdb import MemDB
from tests.api_testing.fake_app import USERS, FakeApp

BASE = "https://app.test"
TOKENS = {"alice": "Bearer tA", "bob": "Bearer tB"}


class App(FakeApp):
    """With a "who am I" address: a retest only trusts a user whose login it can prove."""

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/me":
            return super().__call__(request)
        self.requests.append(request)
        user = USERS.get(request.headers.get("Authorization", ""))
        return httpx.Response(200, json={"id": user}) if user else self._deny(401)


@pytest.fixture
def cipher(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    return FernetCipher()


def factory(app: FakeApp):
    return lambda _repo: httpx.AsyncClient(transport=httpx.MockTransport(app))


async def seed_db(cipher, *, environment: str = "staging", repo_id: str = "repo-1") -> MemDB:
    db = MemDB()
    proof = {"host": "app.test", "token": "t", "verified_at": datetime.now(UTC).isoformat()}
    db.repositories.docs.append({"id": repo_id, "target_url": BASE, "target_environment": environment,
                                 "target_verification": proof})
    for name, header in TOKENS.items():
        await identity_store.create_identity(
            db, repo_id, name=name, role="user", user_id=None, cipher=cipher,
            recipe={"kind": "static_header", "header_name": "Authorization", "value": header})
    return db


def _sessions(client):
    def make(name):
        cfg = {"bearer_token": TOKENS[name].split()[1]} if name in TOKENS else None
        return IdentitySession(identity_from_auth_config(name, cfg), client)
    return make("alice"), make("bob"), IdentitySession(Identity("anonymous", role="anonymous"), client)


async def _confirm(app: FakeApp, build) -> dict:
    """Run the original proof (identities alice/bob) and return its finding, as a scan would store it."""
    async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
        a, b, anon = _sessions(client)
        await client.post(f"{BASE}/api/Notes", json={"t": 1}, headers={"Authorization": TOKENS["alice"]})
        result = await run_proof(build(a, b, anon))
    assert result.outcome == "confirmed", result.reason
    return result.to_finding()


def read_proof(a, b, anon):
    return cross_user_read_proof(f"{BASE}/api/Notes/1", owner=a, attacker=b, anon=anon, owner_id="1",
                                 attacker_id="2", template="/api/Notes/{id}")


def update_proof(a, b, anon):
    return cross_user_update_proof(f"{BASE}/api/Notes", owner=a, attacker=b)


def forge_proof(a, b, anon):
    return forged_owner_proof(f"{BASE}/api/Notes", owner=a, attacker=b, owner_id="1")


def store(db: MemDB, finding: dict, fid: str, repo_id: str = "repo-1", **extra) -> dict:
    doc = {**finding, "id": fid, "repo_id": repo_id, "triage_status": "open", **extra}
    db.vulnerabilities.docs.append(doc)
    return doc


def run(db, cipher, app, ids=None, **kw):
    return asyncio.run(retest_findings(db, kw.pop("repo_id", "repo-1"), ids, client_factory=factory(app),
                                       cipher=cipher, **kw))


def get(db: MemDB, fid: str) -> dict:
    return next(d for d in db.vulnerabilities.docs if d["id"] == fid)


def test_should_close_finding_once_the_app_is_fixed(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    app.flaws.discard("bola_read")
    (res,) = run(db, cipher, app)
    f = get(db, "f1")
    assert res["outcome"] == "fixed" and f["triage_status"] == "resolved" and f["retest_status"] == "fixed"
    assert f["retest_runs"][0]["outcome"] == "not_vulnerable" and f["retest_runs"][0]["evidence"]["chain"]
    events = [(e["from"], e["to"], e["reason"]) for e in db.finding_triage_events.docs]
    assert events == [("open", "confirmed", "retest: finding was confirmed"),
                      ("confirmed", "resolved", "retest passed: FK-BL001")]


def test_should_keep_finding_open_while_still_flawed(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    (res,) = run(db, cipher, app)
    f = get(db, "f1")
    assert res["outcome"] == "still_vulnerable" and f["triage_status"] == "open"
    run(db, cipher, app)
    assert len(get(db, "f1")["retest_runs"]) == 2 and not db.finding_triage_events.docs


def test_should_mark_inconclusive_when_baseline_breaks(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    app.flaws.discard("bola_read")
    app.notes.clear()  # the owner can no longer read their own object: the app changed
    (res,) = run(db, cipher, app)
    f = get(db, "f1")
    assert res["outcome"] == "retest_inconclusive" and res["proof_outcome"] == "skipped"
    assert f["triage_status"] == "open" and f["retest_status"] == "retest_inconclusive"


def test_should_close_a_write_finding_after_fix(cipher):
    app = App("bola_write")
    db = asyncio.run(seed_db(cipher))
    store(db, asyncio.run(_confirm(app, update_proof)), "f1")
    assert retest_record_from_finding(get(db, "f1")).params["collection_url"] == f"{BASE}/api/Notes"
    app.flaws.discard("bola_write")
    before = set(app.notes)
    assert run(db, cipher, app)[0]["outcome"] == "fixed"
    assert set(app.notes) == before  # retest objects cleaned up


def test_should_refuse_production_write_retest_without_approval_but_allow_reads(cipher):
    app = App("bola_read", "mass_assignment")
    db = asyncio.run(seed_db(cipher, environment="production"))
    store(db, asyncio.run(_confirm(app, read_proof)), "read")
    store(db, asyncio.run(_confirm(app, forge_proof)), "write")
    app.requests.clear()
    results = {r["finding_id"]: r for r in run(db, cipher, app)}
    assert results["write"]["outcome"] == "refused" and results["read"]["outcome"] == "still_vulnerable"
    assert all(r.method == "GET" for r in app.requests)  # nothing mutating was sent

    approval = build_approval(repo_id="repo-1", environment="production", actions=["verify"],
                              reason="retest after fix", ttl_hours=1, approver="tok")
    db.approvals.docs.append(approval)
    assert run(db, cipher, app, ["write"], authorization_id=approval["id"])[0]["outcome"] == "still_vulnerable"
    wrong = build_approval(repo_id="repo-2", environment="production", actions=["verify"],
                           reason="retest after fix", ttl_hours=1, approver="tok")
    db.approvals.docs.append(wrong)
    assert run(db, cipher, app, ["write"], authorization_id=wrong["id"])[0]["outcome"] == "refused"


def test_should_report_unretestable_and_foreign_findings(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    finding = asyncio.run(_confirm(app, read_proof))
    store(db, finding, "other", repo_id="repo-2")
    store(db, {**finding, "test_id": "FK-UNKNOWN", "evidence_bundle": {}}, "odd")
    store(db, finding, "closed", triage_status="resolved")
    res = {r["finding_id"]: r for r in run(db, cipher, app, ["other", "odd", "closed", "ghost"])}
    assert res["other"]["outcome"] == res["ghost"]["outcome"] == "not_found"
    assert res["odd"]["outcome"] == "not_retestable" and res["closed"]["outcome"] == "not_retestable"
    assert "retest_runs" not in get(db, "other")


def test_should_not_retest_when_identity_is_not_stored(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    db.api_identities.docs[:] = [d for d in db.api_identities.docs if d["name"] != "bob"]
    (res,) = run(db, cipher, app)
    assert res["outcome"] == "not_retestable" and "bob" in res["reason"]


def test_should_pick_only_findings_on_routes_served_by_changed_files(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    finding = asyncio.run(_confirm(app, read_proof))
    store(db, finding, "notes")
    widget = {"test_id": "FK-BL001", "proof_outcome": "confirmed",
              "retest": {"test_id": "FK-BL001", "kind": "bola_read", "identities": {"owner": "alice",
                         "attacker": "bob"}, "params": {"url": f"{BASE}/api/Widgets/9", "owner_id": "1",
                         "template": "/api/Widgets/{id}"}}}
    store(db, widget, "widgets")
    db.api_code_routes.docs += [
        {"repo_id": "repo-1", "method": "GET", "template": "/api/Notes/{id}", "file": "src/notes.js"},
        {"repo_id": "repo-1", "method": "GET", "template": "/api/Widgets/{id}", "file": "src/widgets.js"}]
    app.flaws.discard("bola_read")

    def go(files):
        return asyncio.run(retest_after_merge(db, "repo-1", files, client_factory=factory(app), cipher=cipher))

    assert go(["docs/readme.md"]) == []
    (res,) = go(["backend/src/notes.js"])
    assert res["finding_id"] == "notes" and res["outcome"] == "fixed"
    assert "retest_runs" not in get(db, "widgets")


def test_should_never_accept_secrets_in_a_retest_record():
    with pytest.raises(RetestError, match="secrets"):
        parse_record({"test_id": "FK-X", "kind": "bola_read", "params": {"headers": {"Authorization": "x"}}})
    with pytest.raises(RetestError):
        parse_record({"test_id": "FK-X", "kind": "bola_read", "unexpected": 1})


def test_should_let_new_checks_register_a_builder_and_retest_params():
    seen = {}

    def builder(record, sessions):
        seen["roles"] = sorted(sessions)
        return read_proof(sessions["owner"], sessions["attacker"], sessions["anon"])

    register_retest("custom_kind", builder, test_ids=("FK-CUSTOM",))
    assert "custom_kind" in registered_kinds()
    finding = {"test_id": "FK-CUSTOM", "retest_params": {"kind": "custom_kind", "identities": {"owner": "a"},
                                                         "expected_safe": "HTTP 403"}}
    record = retest_record_from_finding(finding)
    assert record.kind == "custom_kind" and record.test_id == "FK-CUSTOM" and record.expected_safe == "HTTP 403"


def test_should_derive_record_from_probe_replay():
    finding = {"test_id": "FK-BL001", "replay": {"kind": "bola_read", "url": f"{BASE}/api/Notes/1",
                                                 "owner_id": "1", "attacker": "secondary"}}
    record = retest_record_from_finding(finding)
    assert record.identities == {"owner": "primary", "attacker": "secondary"}
    assert record.params["url"].endswith("/api/Notes/1")


def test_should_not_close_a_finding_when_the_attacker_login_is_stale(cipher):
    app = App("bola_read")
    db = asyncio.run(seed_db(cipher))
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    db.api_identities.docs[:] = [d for d in db.api_identities.docs if d["name"] != "bob"]
    asyncio.run(identity_store.create_identity(
        db, "repo-1", name="bob", role="user", user_id=None, cipher=cipher,
        recipe={"kind": "static_header", "header_name": "Authorization", "value": "Bearer expired"}))
    (res,) = run(db, cipher, app)
    assert res["outcome"] == "retest_inconclusive" and "bob" in res["reason"]
    assert get(db, "f1")["triage_status"] == "open"
