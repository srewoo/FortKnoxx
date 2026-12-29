"""The shapes of a login recipe, validated at the boundary (unknown fields rejected)."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from engines.api_testing.browser.contract import Step, TokenFrom
from engines.api_testing.safe_get import is_safe_to_open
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


_HOST = re.compile(r"^[a-z0-9.-]{1,253}(:[0-9]{1,5})?$")
_CAPTURABLE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_NEVER_CAPTURED = frozenset({"host", "content-length", "transfer-encoding", "connection", "x-fortknoxx-scan"})


class BrowserLogin(_TwoFactor):
    """A login that runs in a real browser (ADR-025). It counts only once ``check_url`` passed."""

    kind: Literal["browser_login"]
    login_url: str = _URL
    check_url: str = _URL
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    totp_algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"
    totp_digits: int = Field(default=6, ge=6, le=8)
    totp_period: int = Field(default=30, ge=15, le=120)
    steps: list[Step] = Field(default_factory=list, max_length=20)  # empty: the one-screen guess
    identity_hosts: list[str] = Field(default_factory=list, max_length=3)  # may receive the credentials
    resource_hosts: list[str] = Field(default_factory=list, max_length=10)  # scripts and styles only
    token_from: list[TokenFrom] = Field(default_factory=list, max_length=3)
    capture_headers: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("identity_hosts", "resource_hosts")
    @classmethod
    def _host_names(cls, hosts: list[str]) -> list[str]:
        if not all(_HOST.match(host) for host in hosts):
            raise ValueError("list host names, each optionally with :port, in lower case")
        return hosts

    @field_validator("capture_headers")
    @classmethod
    def _header_names(cls, names: list[str]) -> list[str]:
        if not all(_CAPTURABLE.match(n) and n.lower() not in _NEVER_CAPTURED for n in names):
            raise ValueError("not a header that may be copied from the browser")
        return names

    @model_validator(mode="after")
    def _complete(self) -> BrowserLogin:
        if self.totp_url or self.totp_field != "code":
            raise ValueError("totp_url and totp_field do not apply to a browser login")
        if not is_safe_to_open(self.check_url):
            raise ValueError("check_url looks like an address that changes something")
        for step in self.steps:
            if step.action != "press_enter" and not step.selector:
                raise ValueError(f"the step {step.action} needs a selector")
            if step.action == "fill" and step.value is None:
                raise ValueError("the step fill needs a value")
        return self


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
    StaticHeader
    | CookieRecipe
    | JsonLogin
    | FormLogin
    | BrowserLogin
    | OAuth2ClientCredentials
    | OAuth2Password,
    Field(discriminator="kind"),
]
