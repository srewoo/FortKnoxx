"""Probes that act as a test user run, or count as complete, only when that login is verified."""

from __future__ import annotations

import socket
from types import SimpleNamespace

import httpx
import pytest

from tests.test_dast_orchestrator import _MemCol


@pytest.mark.asyncio
@pytest.mark.parametrize("password", ["pw", "WRONG"])
async def test_identity_probes_are_not_completed_for_users_whose_login_is_not_verified(monkeypatch, password):
    import services.dast_orchestrator as orch
    from engines.api_testing.identities import Identity, parse_recipe
    from tests.api_testing.login_apps import BASE, ROUTES, SiteApp, form_recipe

    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", a[1]))],
    )

    async def routes(db, repo_id):
        return ROUTES

    monkeypatch.setattr("services.scan_logins.known_routes", routes)
    monkeypatch.setattr("engines.api_testing.scan_access.known_routes", routes)

    class _Any(_MemCol):
        async def insert_one(self, doc):
            self.docs.append(doc)

    class _DB(SimpleNamespace):
        def __getitem__(self, key):
            return self.__dict__.setdefault(key, _Any())

        __getattr__ = __getitem__

    db = _DB(scans=_Any())
    db.scans.docs.append({"id": "s", "repo_id": "r", "status": "queued"})

    def auth(name):
        secret = None if password == "pw" else password
        return {
            "cookie": "sid=anon",
            "identity": Identity(name, recipe=parse_recipe(form_recipe(name, secret))),
        }

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(SiteApp("redirect", open_notes=True))
    ) as client:
        result = await orch.run_dast_scan(
            db,
            scan_id="s",
            repo_id="r",
            target_url=BASE,
            auth_config=auth("ann"),
            secondary_auth_config=auth("bob"),
            http_client=client,
            max_crawl_pages=1,
            enable_access_suite=True,
            enable_write_access=True,
            enable_jwt_tampering=True,
            probe_paths=["/api/notes"],
        )
    ledger = result["coverage_ledger"]
    ran = {r["name"]: r["status"] for r in db.scans.docs[0]["coverage_ledger"]["scanners_executed"]
           if isinstance(r, dict)}  # fmt: skip
    failed = {r["name"]: r for r in ledger["scanners_failed_or_skipped"]}
    identity_based = {"MultiRoleProber", "JwtProbe", "WriteAccessProbe", "AccessSuite"}
    if password == "pw":
        # The login is verified, so no identity probe may be blamed on it, and the one probe with
        # real work to do (two valid roles) must complete. A probe that is listed is listed only
        # because it had nothing to try (not_run/skipped), never as a failure, and never silently
        # counted complete.
        blamed = {name for name, run in failed.items() if "login" in str(run.get("error")).lower()}
        assert not identity_based & blamed, failed
        assert ran.get("MultiRoleProber") == "completed" and "MultiRoleProber" not in failed, (failed, ran)
        for name in identity_based & set(failed):
            assert failed[name]["status"] != "failed", (name, failed[name])
        return
    assert identity_based <= set(failed), (failed, ran)
    assert failed["JwtProbe"]["status"] == failed["WriteAccessProbe"]["status"] == "skipped"
    assert "could not be verified" in failed["JwtProbe"]["error"]
    assert result["status"] == "partial"
