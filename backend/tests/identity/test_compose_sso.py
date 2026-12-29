"""The compose file must hand the SSO settings to the API, and the client secret to it alone."""

from __future__ import annotations

from pathlib import Path

import yaml

COMPOSE = Path(__file__).resolve().parents[3] / "docker-compose.yml"
NEEDED = (
    "OIDC_ISSUER OIDC_CLIENT_ID OIDC_CLIENT_SECRET OIDC_REDIRECT_URI OIDC_SCOPES OIDC_DISPLAY_NAME "
    "OIDC_ROLE_CLAIM OIDC_ROLE_MAP OIDC_BOOTSTRAP_ADMINS OIDC_REQUIRE_MFA OIDC_MFA_AMR OIDC_ACR_VALUES "
    "UI_TOKEN_LOGIN ENV_TOKENS SESSION_IDLE_MINUTES SESSION_ABSOLUTE_HOURS TOKEN_OWNER_STALE_DAYS PUBLIC_URL"
).split()


def _environment(service: str) -> dict[str, str]:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"][service]["environment"]


def test_should_pass_every_sign_in_setting_to_the_api():
    environment = _environment("backend")
    assert [name for name in NEEDED if f"FORTKNOXX_{name}" not in environment] == []


def test_should_keep_the_client_secret_away_from_the_process_that_parses_untrusted_code():
    assert _environment("backend")["FORTKNOXX_OIDC_CLIENT_SECRET"] == "${FORTKNOXX_OIDC_CLIENT_SECRET:-}"
    assert _environment("scan-worker")["FORTKNOXX_OIDC_CLIENT_SECRET"] == ""
