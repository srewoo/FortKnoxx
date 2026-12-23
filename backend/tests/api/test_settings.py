"""Tests for api.routes.settings — scanner toggles, AI toggles."""

from __future__ import annotations


def test_get_settings_returns_response_shape(client):
    resp = client.get("/api/settings")
    assert resp.status_code == 200
    body = resp.json()
    assert "llm_api_keys" in body


def test_get_installed_scanners_lists_known_scanners(client):
    resp = client.get("/api/settings/scanners")
    body = resp.json()
    # The dict must contain at least these well-known scanners.
    assert {"semgrep", "gitleaks", "trivy", "checkov", "bandit"}.issubset(body.keys())
    # Each entry has the documented shape.
    for entry in body.values():
        assert "name" in entry and "type" in entry and "installed" in entry
        assert isinstance(entry["installed"], bool)


def test_get_scanners_config_returns_persisted_state(client):
    resp = client.get("/api/settings/scanners/config")
    assert resp.status_code == 200
    # ScannerSettings has "enable_*" fields; sanity-check one.
    body = resp.json()
    assert "enable_semgrep" in body


def test_put_scanners_config_acks(client):
    resp = client.put(
        "/api/settings/scanners",
        json={"enable_semgrep": False},
    )
    assert resp.status_code == 200
    assert resp.json()["message"].lower().startswith("scanner settings updated")


def test_get_ai_scanners_returns_settings(client):
    resp = client.get("/api/settings/ai-scanners")
    body = resp.json()
    assert isinstance(body["enable_business_logic_scanner"], bool)
    assert "enable_zero_day_detector" not in body, "ML engine archived (ADR-012)"


def test_post_ai_scanners_only_updates_provided_fields(client, fake_db):
    # Toggle one field; the snapshot still carries the others.
    resp = client.post(
        "/api/settings/ai-scanners",
        json={"enable_auth_scanner": True},
    )
    body = resp.json()
    assert body["message"].lower().startswith("ai scanner settings updated")
    # The unchanged keys should still be present in the returned snapshot.
    assert "enable_business_logic_scanner" in body["updated"]
