"""Refuse to run on an open database, and say plainly why a login failed.

WHY: anyone who can write to the database can add an admin token, so a
MongoDB without authentication on a network is a full takeover.
"""

from __future__ import annotations

import ipaddress
import os
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from pymongo.errors import OperationFailure, PyMongoError

OPT_OUT = "FORTKNOXX_ALLOW_UNAUTHENTICATED_DB"
_RUNBOOK = "docs/runbooks/mongo-enable-auth.md"
_REFUSED_LOGIN = frozenset({13, 18})  # Unauthorized, AuthenticationFailed
# Mechanisms that prove identity without a user name in the URL.
_USERLESS_MECHANISMS = frozenset({"MONGODB-X509", "MONGODB-AWS"})


class DatabaseSetupError(RuntimeError):
    """The database cannot be used as configured. Messages never hold secrets."""


def _is_loopback(member: str) -> bool:
    if member.startswith("["):
        host = member[1:].partition("]")[0]
    else:
        host = unquote(member if member.endswith(".sock") else member.partition(":")[0])
    if host.lower() == "localhost" or (host.startswith("/") and host.endswith(".sock")):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_credentials(url: str) -> None:
    """Raise unless ``url`` logs in, stays on this machine, or the opt-out is set."""
    if os.environ.get(OPT_OUT, "").lower() == "true":
        return
    parts = urlsplit(url)
    userinfo, _, members = parts.netloc.rpartition("@")
    mechanisms = {m.upper() for m in parse_qs(parts.query).get("authMechanism", [])}
    if userinfo.partition(":")[0] or mechanisms & _USERLESS_MECHANISMS:
        return
    # srv records name hosts we cannot see here, so they are never "local".
    if parts.scheme == "mongodb" and all(_is_loopback(m) for m in members.split(",")):
        return
    raise DatabaseSetupError(
        "MONGO_URL names a database on another host without credentials. Add a user and "
        f"password to the URL (see {_RUNBOOK}), or set {OPT_OUT}=true if this database is "
        "protected some other way."
    )


async def check_database_access(db: Any) -> None:
    """Run a command that needs a login: ``ping`` succeeds without one."""
    try:
        await db.list_collection_names()
    except OperationFailure as exc:
        if exc.code not in _REFUSED_LOGIN:
            raise DatabaseSetupError(f"MongoDB rejected the start-up check: {exc}") from exc
        raise DatabaseSetupError(
            "MongoDB refused the login in MONGO_URL. Check the user name and password. "
            "A data volume created before authentication was required has no user yet: "
            f"follow {_RUNBOOK}."
        ) from exc
    except PyMongoError as exc:
        raise DatabaseSetupError(f"Cannot reach MongoDB, check MONGO_URL: {exc}") from exc
