"""Tests for api.routes.health."""

from __future__ import annotations


def test_root_returns_version(client):
    resp = client.get("/api/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["message"] == "Security Intelligence Platform API"
    assert body["version"] == "1.0.0"


def test_health_when_db_pings(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"
    # No scanner report bound in tests — should remain None.
    assert body["scanners"] is None


def test_scanner_health_returns_fresh_report_when_unbound(client, monkeypatch):
    # When no cached report exists, the route runs check_all_scanners.
    # The fake settings manager returns an empty config; we stub the
    # scanner check to avoid touching real binaries.
    from api.routes import health as health_module

    class _FakeReport:
        def to_dict(self):
            return {"available": [], "unavailable": [], "stub": True}

    async def _fake_check(_settings):
        return _FakeReport()

    monkeypatch.setattr(health_module, "check_all_scanners", _fake_check)

    resp = client.get("/api/scanners/health")
    assert resp.status_code == 200
    assert resp.json() == {"available": [], "unavailable": [], "stub": True}


def test_should_report_ready_when_database_pings(client, monkeypatch):
    from api import deps
    from tests.api.conftest import FakeMongoClient

    monkeypatch.setattr(deps.state, "client", FakeMongoClient())
    resp = client.get("/api/ready")
    assert resp.status_code == 200 and resp.json()["checks"]["database"] == "ok"


def test_should_report_not_ready_without_leaking_error_details(client, monkeypatch):
    from api import deps

    class _Down:
        class admin:  # noqa: N801 - mimics motor's attribute
            @staticmethod
            async def command(_name):
                raise ConnectionError("mongodb://admin:hunter2@db:27017 refused")

    monkeypatch.setattr(deps.state, "client", _Down())
    resp = client.get("/api/ready")
    assert resp.status_code == 503
    assert "hunter2" not in resp.text and resp.json()["status"] == "not_ready"
