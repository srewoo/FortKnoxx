"""What a login yields, and how it says it failed."""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field

from engines.api_testing.login_signals import Signature

# Header names that carry a login.
AUTH_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-csrftoken",
        "csrf-token",
        "x-session-token",
    }
)


class LoginFailed(RuntimeError):
    """The recipe did not yield usable auth material. Message never contains secrets."""

    def __init__(
        self, message: str, answer: Signature | None = None, cookies: dict[str, str] | None = None
    ) -> None:
        super().__init__(message)
        self.answer = answer  # what the application said, to compare with a wrong-password try
        self.cookies = cookies or {}  # a refused login may still leave a guest session behind


@dataclass
class AuthMaterial:
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    expires_at: float | None = None
    landing: str | None = None  # where the login sent the browser
    answer: Signature | None = field(default=None, compare=False)
    anonymous_cookies: dict[str, str] = field(default_factory=dict)  # held before signing in
    anonymous_headers: dict[str, str] = field(
        default_factory=dict
    )  # sent before signing in, e.g. a public key

    def is_expired(self, now: float | None = None, skew_s: float = 30.0) -> bool:
        return self.expires_at is not None and (now or time.time()) >= self.expires_at - skew_s


def jwt_expiry(token: str) -> float | None:
    """``exp`` of a JWT, decoded WITHOUT verification (our own test user's token)."""
    parts = token.removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return float(claims["exp"]) if isinstance(claims, dict) and "exp" in claims else None
    except (ValueError, KeyError, TypeError):
        return None
