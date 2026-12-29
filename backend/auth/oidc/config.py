"""SSO settings from the environment, checked before the server starts."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from engines.feature_tiers import experimental_enabled

from ..models import UserRole
from ..principal import DEFAULT_TENANT
from ..switches import env_tokens_enabled, ui_token_login

CALLBACK_PATH = "/api/auth/oidc/callback"
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})


class RoleRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    value: str = Field(min_length=1, max_length=256)
    role: UserRole
    tenant: str = DEFAULT_TENANT


class OidcSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    issuer: str
    client_id: str
    client_secret: str = Field(repr=False)
    redirect_uri: str
    public_url: str
    scopes: str = "openid email profile"
    display_name: str = "SSO"
    role_claim: str = "groups"
    role_map: tuple[RoleRule, ...] = ()
    bootstrap: frozenset[str] = frozenset()  # "sub:<subject>" or "email:<address, lower case>"
    mfa: str = "off"  # off | amr | acr
    mfa_amr: frozenset[str] = frozenset({"mfa"})
    acr_values: tuple[str, ...] = ()
    master_key: str = Field(repr=False)


def _get(env: Mapping[str, str], name: str) -> str:
    return env.get(f"FORTKNOXX_{name}", "").strip()


def _required(env: Mapping[str, str], name: str) -> str:
    if value := _get(env, name):
        return value
    raise ValueError(f"FORTKNOXX_{name} is required when FORTKNOXX_OIDC_ISSUER is set")


def is_https_or_loopback(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOOPBACK)


def _url(env: Mapping[str, str], name: str) -> str:
    value = _required(env, name)
    if not is_https_or_loopback(value) or not urlsplit(value).hostname:
        raise ValueError(f"FORTKNOXX_{name} must be an https URL (http only for localhost)")
    return value


def _secret(env: Mapping[str, str]) -> str:
    if path := _get(env, "OIDC_CLIENT_SECRET_FILE"):
        try:
            value = Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"FORTKNOXX_OIDC_CLIENT_SECRET_FILE cannot be read: {exc.strerror}") from exc
        if value:
            return value
    return _required(env, "OIDC_CLIENT_SECRET")


def _role_map(env: Mapping[str, str]) -> tuple[RoleRule, ...]:
    raw = _get(env, "OIDC_ROLE_MAP")
    if not raw:
        return ()
    try:
        return TypeAdapter(tuple[RoleRule, ...]).validate_python(json.loads(raw))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ValueError(
            f"FORTKNOXX_OIDC_ROLE_MAP is not a list of value/role/tenant entries: {exc}"
        ) from exc


def _bootstrap(env: Mapping[str, str]) -> frozenset[str]:
    entries = set()
    for entry in filter(None, (e.strip() for e in _get(env, "OIDC_BOOTSTRAP_ADMINS").split(","))):
        kind, _, value = entry.partition(":")
        if kind not in ("sub", "email") or not value:
            raise ValueError("FORTKNOXX_OIDC_BOOTSTRAP_ADMINS entries are sub:<subject> or email:<address>")
        entries.add(f"{kind}:{value.lower() if kind == 'email' else value}")
    return frozenset(entries)


def _mfa(env: Mapping[str, str]) -> dict[str, Any]:
    mode = _get(env, "OIDC_REQUIRE_MFA").lower() or "off"
    if mode not in ("off", "amr", "acr"):
        raise ValueError("FORTKNOXX_OIDC_REQUIRE_MFA must be off, amr or acr")
    acr = tuple(_get(env, "OIDC_ACR_VALUES").split())
    if mode == "acr" and not acr:
        raise ValueError("FORTKNOXX_OIDC_ACR_VALUES is required when FORTKNOXX_OIDC_REQUIRE_MFA=acr")
    amr = frozenset(_get(env, "OIDC_MFA_AMR").replace(",", " ").split()) or frozenset({"mfa"})
    return {"mfa": mode, "acr_values": acr, "mfa_amr": amr}


def _check_switches(env: Mapping[str, str]) -> None:
    """A typo in one of these must not silently leave a way in open."""
    for name, allowed in (("ENV_TOKENS", ("enabled", "disabled")), ("UI_TOKEN_LOGIN", ("true", "false"))):
        if _get(env, name).lower() not in ("", *allowed):
            raise ValueError(f"FORTKNOXX_{name} must be {' or '.join(allowed)}")


def _check_combination(env: Mapping[str, str], public_url: str) -> None:
    if env.get("FORTKNOXX_AUTH_DISABLED", "").strip().lower() == "true":
        raise ValueError("FORTKNOXX_AUTH_DISABLED=true cannot be combined with SSO")
    insecure = env.get("FORTKNOXX_INSECURE_COOKIES", "").strip().lower() == "true"
    if insecure and public_url.startswith("https://"):
        raise ValueError("FORTKNOXX_INSECURE_COOKIES=true cannot be used with an https FORTKNOXX_PUBLIC_URL")
    if not env.get("ENCRYPTION_MASTER_KEY", "").strip():
        raise ValueError("ENCRYPTION_MASTER_KEY is required for SSO: it keys the sign-in cookie")
    if not experimental_enabled("sso", dict(env)):
        raise ValueError("SSO is experimental: add sso to FORTKNOXX_EXPERIMENTAL to use it")


def load_settings(env: Mapping[str, str]) -> OidcSettings | None:
    """None when SSO is off; ValueError when the settings cannot be used as they stand."""
    _check_switches(env)
    if not _get(env, "OIDC_ISSUER"):
        if not env_tokens_enabled(env):
            raise ValueError("FORTKNOXX_ENV_TOKENS=disabled needs SSO, or nobody could administer")
        return None
    public_url = _url(env, "PUBLIC_URL").rstrip("/")
    redirect = _url(env, "OIDC_REDIRECT_URI")
    if not urlsplit(redirect).path.endswith(CALLBACK_PATH):
        raise ValueError(f"FORTKNOXX_OIDC_REDIRECT_URI must end in {CALLBACK_PATH}")
    _check_combination(env, public_url)
    scopes = _get(env, "OIDC_SCOPES") or "openid email profile"
    if "openid" not in scopes.split():
        raise ValueError("FORTKNOXX_OIDC_SCOPES must contain openid")
    ui_token_login(env)
    return OidcSettings(
        issuer=_url(env, "OIDC_ISSUER"), client_id=_required(env, "OIDC_CLIENT_ID"),
        client_secret=_secret(env), redirect_uri=redirect, public_url=public_url, scopes=scopes,
        display_name=_get(env, "OIDC_DISPLAY_NAME") or "SSO",
        role_claim=_get(env, "OIDC_ROLE_CLAIM") or "groups", role_map=_role_map(env),
        bootstrap=_bootstrap(env), master_key=env["ENCRYPTION_MASTER_KEY"].strip(), **_mfa(env),
    )  # fmt: skip
