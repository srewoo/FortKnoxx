"""What a field's name says about who may choose its value."""

from __future__ import annotations

import re
from typing import Any

from engines.api_testing.context import OWNER_KEYS
from engines.api_testing.safe_get import ACCOUNT_FIELD

_WORD = re.compile(r"[A-Z]+s?(?![a-z])|[A-Z]?[a-z]+|\d+")
_IDS = frozenset({"id", "ids", "uuid", "uuids"})
_PRIVILEGE = frozenset(
    {"role", "roles", "admin", "admins", "administrator", "permission", "permissions", "privilege",
     "privileges", "superuser", "staff", "verified", "groups", "scope", "scopes"}
)  # fmt: skip
_OVERRIDES = frozenset({"httpmethod", "xhttpmethod", "xmethodoverride", "methodoverride",
                        "httpmethodoverride", "xhttpmethodoverride"})  # fmt: skip
_SECRETS = frozenset({"password", "passwd", "pwd", "secret", "token", "key", "card", "cvv", "iban", "ssn",
                      "pin", "passphrase"})  # fmt: skip
_STANDING = frozenset(
    {"active", "enabled", "disabled", "deleted", "locked", "banned", "suspended", "blocked"}
)
_SERVER = frozenset({"id", "_id", "uuid", "createdat", "updatedat", "version", "etag"})


def words(name: str) -> list[str]:
    """``userID``, ``user_id`` and ``UserId`` all give ``user``, ``id``."""
    return [w.lower() for w in _WORD.findall(name)]


def is_reference(name: str, schema: dict[str, Any]) -> bool:
    """True when the value names a record: making one up could name another person's."""
    parts = words(name)
    if parts and parts[-1] in _IDS:
        return True
    # ``userid`` is not two words, and a small number is very likely to be a real id.
    return name.lower().endswith("id") and schema.get("type") == "integer"


def is_owner(name: str) -> bool:
    return name in OWNER_KEYS


def is_privilege(name: str) -> bool:
    parts = words(name)
    joined = "".join(parts)  # ``superUser`` and ``access_level`` are one word each
    return (
        bool(_PRIVILEGE & set(parts))
        or any(known in joined for known in ("superuser", "accesslevel"))
        or name.lower().endswith("admin")
    )


def is_method_override(name: str) -> bool:
    """A field some frameworks read as the request's real method."""
    return name.lower() == "_method" or re.sub(r"[^a-z]", "", name.lower()) in _OVERRIDES


def is_server_named(name: str) -> bool:
    return name.lower() in _SERVER or name.endswith("_at")


def is_protected(name: str) -> bool:
    """Not to be changed to see whether a write works: identity, rights, secrets or standing."""
    return (
        is_reference(name, {})
        or is_owner(name)
        or is_privilege(name)
        or is_method_override(name)
        or is_server_named(name)
        or bool((_SECRETS | _STANDING) & set(words(name)))
        or bool(ACCOUNT_FIELD.search(name))
    )
