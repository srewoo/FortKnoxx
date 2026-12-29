"""Which person is behind a caller, and who counts as somebody else."""

from __future__ import annotations

from .principal import Principal

_WITH_A_PERSON = frozenset({"user", "api_token", "mcp"})


def actor_id(principal: Principal) -> str:
    """For the audit trail and triage history: the person when known, else the token."""
    return principal.user_id or principal.token_id


def person_id(principal: Principal) -> str | None:
    """The person who asked, or None when no person can be named."""
    return principal.user_id if principal.kind in _WITH_A_PERSON else None


def may_second(requested_by_person: str | None, principal: Principal) -> bool:
    """Only a signed-in person, never a token acting for one, can be the second."""
    return bool(requested_by_person and principal.kind == "user" and principal.user_id != requested_by_person)
