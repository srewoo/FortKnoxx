"""Sign-in settings that other modules need without loading the whole SSO configuration.

Read on every call: turning SSO or a way of signing in off must end sessions at once
after a restart, not when they happen to expire.
"""

from __future__ import annotations

import os
from collections.abc import Mapping


def _value(name: str, env: Mapping[str, str] | None) -> str:
    return (os.environ if env is None else env).get(f"FORTKNOXX_{name}", "").strip().lower()


def sso_configured(env: Mapping[str, str] | None = None) -> bool:
    return bool(_value("OIDC_ISSUER", env))


def mfa_required(env: Mapping[str, str] | None = None) -> bool:
    return sso_configured(env) and _value("OIDC_REQUIRE_MFA", env) not in ("", "off")


def env_tokens_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Admin tokens from the environment (and the generated one). The agent PAT is separate."""
    return _value("ENV_TOKENS", env) != "disabled"


def ui_token_login(env: Mapping[str, str] | None = None) -> bool:
    """May a browser sign in by pasting a token? Off by default when MFA is required,
    because a token has no second factor."""
    chosen = _value("UI_TOKEN_LOGIN", env)
    return chosen == "true" if chosen else not mfa_required(env)
