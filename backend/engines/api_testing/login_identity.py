"""Does an answer name the user who signed in, rather than a guest or nobody?"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import httpx

from engines.api_testing.login_signals import json_of

if TYPE_CHECKING:
    from engines.api_testing.identities import Identity

_WHO = ("id", "email", "username", "user_id", "userId")
_ID_KEYS = ("id", "user_id", "userId")
_GUEST = re.compile(r"^(guest|anon)", re.IGNORECASE)
# Words any page may carry, so finding one says nothing about who is signed in.
_COMMON_WORDS = frozenset({"admin", "administrator", "user", "test", "root", "guest", "demo"})
_SIGN_OUT = re.compile(r"(href|action)=[\"'][^\"']*(log|sign)[-_]?(out|off)|>\s*(log|sign)\s?(out|off)\s*<",
                       re.IGNORECASE)  # fmt: skip
_MARKUP = re.compile(r"<(script|style)\b.*?</\1>|<[^>]*>", re.IGNORECASE | re.DOTALL)


def _levels(resp: httpx.Response) -> list[dict[str, Any]]:
    """The JSON object and the ``user`` / ``data`` objects it wraps."""
    doc, out = json_of(resp), []
    while isinstance(doc, dict) and len(out) < 3:
        out.append(doc)
        doc = doc.get("user") or doc.get("data")
    return out


def is_guest(doc: dict[str, Any]) -> bool:
    return any(_GUEST.match(str(doc.get(k) or "")) for k in ("id", "username", "role", "type"))


def names_someone(resp: httpx.Response) -> bool:
    levels = _levels(resp)
    if any(is_guest(d) for d in levels):
        return False
    return any(d.get(k) not in (None, "") for d in levels for k in _WHO)


def _in_text(resp: httpx.Response, name: str) -> bool:
    if len(name) < 3 or name.lower() in _COMMON_WORDS:
        return False
    return bool(re.search(rf"(?<![\w.@-]){re.escape(name)}(?![\w@-])", _MARKUP.sub(" ", resp.text)))


def shows_account(resp: httpx.Response) -> bool:
    """A page naming a user proves little alone: a guest page can echo the name that was typed."""
    return json_of(resp) is not None or bool(_SIGN_OUT.search(resp.text))


def marker_in(identity: Identity, resp: httpx.Response) -> str | None:
    """The configured username or user id as this answer shows it; None when it shows neither."""
    name = str(getattr(identity.recipe, "username", "") or "")
    for doc in _levels(resp):
        if name and any(str(doc.get(k)) == name for k in ("username", "email", "name")):
            return name
        if identity.user_id and any(str(doc.get(k)) == identity.user_id for k in _ID_KEYS):
            return identity.user_id
    return name if json_of(resp) is None and name and _in_text(resp, name) else None
