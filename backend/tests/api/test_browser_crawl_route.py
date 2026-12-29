"""Asking a live scan for the browser crawl (ADR-025)."""

from __future__ import annotations

from auth.models import UserRole
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures


def start(client, db, monkeypatch, ran, **options):
    async def run(_db, **kwargs):
        ran.append(kwargs)

    monkeypatch.setattr("services.live_jobs.run_dast_scan", run)
    db.repositories.docs[0].update(target_url="http://10.0.0.5", allow_private_dast=True,
                                   target_environment="staging")  # fmt: skip
    lead = issue(db, "acme", UserRole.SECURITY_LEAD)
    return client.post("/api/scans/repo-1/dast", headers=lead, json={"enable_browser_crawl": True, **options})


def test_a_crawl_is_refused_while_the_feature_is_off(client, db, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    count = len(db.scans.docs)
    answer = start(client, db, monkeypatch, [])
    assert answer.status_code == 422 and "FORTKNOXX_EXPERIMENTAL" in answer.json()["detail"]
    assert len(db.scans.docs) == count


def test_the_request_reaches_the_queued_scan(client, db, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl")
    assert start(client, db, monkeypatch, []).status_code == 200
    assert db.scans.docs[-1]["job"]["options"]["enable_browser_crawl"] is True


def test_the_script_proof_needs_the_crawl_and_its_own_flag(client, db, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl")
    answer = start(client, db, monkeypatch, [], enable_client_xss=True)
    assert answer.status_code == 422 and "client_xss" in answer.json()["detail"]
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl,client_xss")
    answer = start(client, db, monkeypatch, [], enable_browser_crawl=False, enable_client_xss=True)
    assert answer.status_code == 422 and "crawl" in answer.json()["detail"]


def test_the_page_is_told_which_browser_features_are_on(client, db, monkeypatch):
    headers = issue(db, "acme", UserRole.SECURITY_LEAD)

    def offered(flags: str) -> dict[str, bool]:
        monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", flags)
        return client.get("/api/repositories/repo-1/dast-target", headers=headers).json()["browser"]

    assert offered("") == {"login": False, "crawl": False, "script_proof": False}
    assert offered("browser_login,browser_crawl") == {"login": True, "crawl": True, "script_proof": False}
    assert offered("client_xss")["script_proof"] is False, "the proof needs the crawl"
