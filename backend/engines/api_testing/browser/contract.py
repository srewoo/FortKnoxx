"""The shapes exchanged with the browser runner (version 1), and how a browser login fails.

The runner has its own copy (apps/browser-runner/src/fkx_browser/contract.py);
tests/browser/test_browser_login.py holds the two equal.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from engines.api_testing.auth_material import LoginFailed

Action = Literal["fill_username", "fill_password", "fill_totp", "fill", "click", "press_enter", "wait_for"]
Outcome = Literal[
    "ok", "unsupported_captcha", "unsupported_webauthn", "unsupported_second_factor", "bad_step",
    "credentials_rejected", "totp_rejected", "blocked_host", "timeout", "browser_unavailable",
    "sandbox_unavailable", "crashed",
]  # fmt: skip


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Step(_Strict):
    action: Action
    selector: str | None = Field(default=None, max_length=500)
    value: str | None = Field(default=None, max_length=500)
    timeout_ms: int = Field(default=10_000, ge=100, le=30_000)


class TokenFrom(_Strict):
    storage: Literal["local", "session"]
    key: str = Field(min_length=1, max_length=256)
    json_path: str | None = Field(default=None, max_length=256)
    header: str = Field(default="Authorization", pattern=r"^[A-Za-z0-9-]{1,64}$")
    prefix: str = Field(default="Bearer ", max_length=32)


class Pin(_Strict):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    ip: str = Field(min_length=2, max_length=64)
    kind: Literal["target", "identity", "resource"]


class Code(_Strict):
    valid_from: int = Field(ge=0)
    code: str = Field(pattern=r"^[0-9]{6,8}$")


class LoginJob(_Strict):
    version: Literal[1] = 1
    mode: Literal["login"] = "login"
    pins: list[Pin] = Field(min_length=1, max_length=20)
    login_url: str = Field(max_length=2048)
    check_origin: str = Field(max_length=2048)
    username: str = Field(max_length=512)
    password: str = Field(max_length=8192)
    codes: list[Code] = Field(default_factory=list, max_length=16)
    totp_period: int = Field(default=30, ge=15, le=120)
    steps: list[Step] = Field(default_factory=list, max_length=20)
    token_from: list[TokenFrom] = Field(default_factory=list, max_length=3)
    capture_headers: list[str] = Field(default_factory=list, max_length=5)
    user_agent_suffix: str = Field(default="", max_length=128)
    deadline_s: int = Field(default=90, ge=5, le=300)


class Cookie(_Strict):
    name: str = Field(max_length=256)
    value: str = Field(max_length=4096)
    path: str = Field(default="/", max_length=2048)


class Input(_Strict):
    type: str = Field(max_length=32)
    name: str = Field(default="", max_length=128)
    autocomplete: str = Field(default="", max_length=64)


class LoginResult(_Strict):
    version: Literal[1] = 1
    outcome: Outcome
    step_index: int | None = Field(default=None, ge=0, le=20)
    action: str | None = Field(default=None, max_length=32)
    final_url: str = Field(default="", max_length=2048)
    inputs: list[Input] = Field(default_factory=list, max_length=20)
    page_message: str = Field(default="", max_length=300)
    blocked_hosts: dict[str, int] = Field(default_factory=dict, max_length=50)
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    public_headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    cookies: list[Cookie] = Field(default_factory=list, max_length=50)
    code_period: int | None = Field(default=None, ge=0)
    sandboxed: bool = False


class BrowserLoginFailed(LoginFailed):
    """``outcome`` is the reason in one word; ``result`` is what the runner saw, if it ran."""

    def __init__(self, outcome: str, message: str, result: LoginResult | None = None) -> None:
        super().__init__(message)
        self.outcome, self.result = outcome, result
