"""The shapes of a login recipe, validated at the boundary (unknown fields rejected)."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from engines.api_testing.totp import decode_secret, totp

_URL = Field(min_length=1, max_length=2048)
_SECRET = Field(min_length=1, max_length=8192)


class _Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # How the scan proves the login worked: auto (may try one wrong password), passive, off.
    verify_login: Literal["auto", "passive", "off"] = "auto"
    # A page that only a signed-in user gets, and optionally text it must contain.
    check_url: str | None = Field(default=None, max_length=2048)
    check_contains: str | None = Field(default=None, max_length=512)
    # Off by default: a wrong password on production can lock the account.
    wrong_password_check_on_production: bool = False


class StaticHeader(_Recipe):
    kind: Literal["static_header"]
    header_name: str = Field(default="Authorization", min_length=1, max_length=128)
    value: str = _SECRET


class CookieRecipe(_Recipe):
    kind: Literal["cookie"]
    cookie: str = _SECRET


class _TwoFactor(_Recipe):
    """Second factor. Without ``totp_url`` the code is sent along with the password."""

    totp_secret: str | None = Field(default=None, min_length=8, max_length=256)
    totp_field: str = Field(default="code", min_length=1, max_length=128)
    totp_url: str | None = Field(default=None, max_length=2048)

    @field_validator("totp_secret")
    @classmethod
    def _is_a_secret(cls, value: str | None) -> str | None:
        if value is not None:
            decode_secret(value)
        return value

    def code(self) -> dict[str, str]:
        return {self.totp_field: totp(self.totp_secret)} if self.totp_secret else {}


class JsonLogin(_TwoFactor):
    kind: Literal["json_login"]
    login_url: str = _URL
    username_field: str = "email"
    password_field: str = "password"
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    token_path: str = Field(
        default="token", max_length=256, description="Dotted path, e.g. authentication.token"
    )
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    # Some apps answer the password with a temporary token to send along with the code.
    totp_token_path: str | None = Field(default=None, max_length=256)
    totp_token_field: str | None = Field(default=None, max_length=128)


class FormLogin(_TwoFactor):
    kind: Literal["form_login"]
    login_url: str = _URL
    username_field: str = "username"
    password_field: str = "password"
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    csrf_field: str | None = Field(default=None, max_length=128)


class OAuth2ClientCredentials(_Recipe):
    kind: Literal["oauth2_client_credentials"]
    token_url: str = _URL
    client_id: str = Field(min_length=1, max_length=512)
    client_secret: str = _SECRET
    scope: str | None = None


class OAuth2Password(_Recipe):
    kind: Literal["oauth2_password"]
    token_url: str = _URL
    client_id: str = Field(min_length=1, max_length=512)
    client_secret: str | None = None
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    scope: str | None = None


Recipe = Annotated[
    StaticHeader | CookieRecipe | JsonLogin | FormLogin | OAuth2ClientCredentials | OAuth2Password,
    Field(discriminator="kind"),
]
