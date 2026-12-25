"""Docs exposure and response headers of the real app."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.auth_app import client_for

DOC_PATHS = ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect")


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_API_DOCS", raising=False)


def test_the_real_app_hides_schema_and_docs_by_default():
    from server import app

    client = TestClient(app)
    for path in DOC_PATHS:
        assert client.get(path).status_code == 404, path
    assert app.openapi()["paths"]  # export_openapi.py still gets the schema


def test_the_setting_enables_docs_for_development(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_API_DOCS", "true")
    client = client_for()
    for path in DOC_PATHS[:3]:
        response = client.get(path)
        assert response.status_code == 200, path
    # Swagger loads from a CDN: an API-only policy would leave a blank page.
    assert "content-security-policy" not in client.get("/docs").headers


def test_the_real_app_sends_security_headers():
    from server import app

    headers = TestClient(app).get("/api/repositories").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["content-security-policy"].startswith("default-src 'none'")
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert "strict-transport-security" not in headers


@pytest.mark.parametrize(
    "kwargs",
    [
        {"base_url": "https://testserver"},
        {"headers": {"X-Forwarded-Proto": "https"}},
    ],
)
def test_hsts_only_over_https(kwargs):
    assert "max-age=" in client_for(**kwargs).get("/api/report").headers["strict-transport-security"]


def test_the_html_report_keeps_its_inline_script_but_is_sandboxed():
    csp = client_for().get("/api/report").headers["content-security-policy"]
    assert "script-src 'unsafe-inline'" in csp
    assert "sandbox allow-scripts" in csp
    assert "allow-same-origin" not in csp


def test_an_unhandled_error_still_has_headers_and_leaks_nothing():
    response = client_for().get("/api/boom")
    assert response.status_code == 500
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "secret detail" not in response.text
