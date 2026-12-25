"""Where each test user's login stands, and which users a test leans on."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Literal

LoginState = Literal["verified", "unverified", "failed"]

_used: ContextVar[set[Any] | None] = ContextVar("sessions_used", default=None)
_cleaning: ContextVar[bool] = ContextVar("cleanup_allowed", default=False)


@dataclass
class LoginRecord:
    """Shared by every session of one identity in one scan."""

    state: LoginState | None = None  # None: not checked (callers that never verify)
    reason: str = ""
    lost: bool = False  # it was signed in and the session could not be kept
    control_sent: bool = False  # one wrong-password try per identity per scan
    cleanup_login_failed: bool = False  # a refused password is not tried again for every object
    probe: Any = None  # session_probe.Probe; here so that a later suite of the scan has it too
    # The newest login. Every session of the identity sends it: logging in again could end it.
    material: Any = field(default=None, repr=False)
    on_renew: Callable[[Any], None] | None = field(default=None, repr=False)

    def renew(self, material: Any) -> None:
        self.material = material
        if self.on_renew:
            self.on_renew(material)

    def decide(self, state: LoginState, reason: str) -> LoginRecord:
        self.state, self.reason = state, reason
        return self

    @property
    def blocked(self) -> bool:
        return self.state in ("failed", "unverified")

    def skip_reason(self, name: str) -> str:
        if self.lost:
            return f"login for {name} was lost during the scan and could not be restored"
        return f"login for {name} could not be verified"


class SessionUnavailable(RuntimeError):
    """This identity must not send: the request would go out as nobody in particular.

    Deliberately not an ``httpx.HTTPError``: a test that needs the identity has
    to end as skipped, not read the silence as a refusal.
    """


@contextmanager
def cleanup_allowed() -> Iterator[None]:
    """Removing what the scan created is still attempted with a doubtful session."""
    token = _cleaning.set(True)
    try:
        yield
    finally:
        _cleaning.reset(token)


@contextmanager
def track_use() -> Iterator[set[Any]]:
    used: set[Any] = set()
    token = _used.set(used)
    try:
        yield used
    finally:
        _used.reset(token)


def note_use(session: Any) -> None:
    used = _used.get()
    if used is not None:
        used.add(session)


def is_cleaning() -> bool:
    return _cleaning.get()
