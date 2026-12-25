"""Send-and-record helper shared by proof tests (task 2.2)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

import httpx

from engines.api_testing.evidence import Step, record
from engines.api_testing.identities import Exchange, IdentitySession
from engines.api_testing.login_state import SessionUnavailable, is_cleaning
from engines.api_testing.recipes import LoginFailed


async def act(label: str, session: IdentitySession, method: str, url: str,
              json: Any = None, form: list[tuple[str, str]] | None = None) -> tuple[httpx.Response | None, Step]:
    """Send as ``session``; a transport error yields ``(None, step)`` instead of raising.

    ``form``: fields sent the way a browser submits an HTML form.
    """
    if form is None:
        exchange = Exchange(method, url, json=json)
    else:
        exchange = Exchange(method, url, {"Content-Type": "application/x-www-form-urlencoded"},
                            content=urlencode(form).encode())
    try:
        resp = await session.send(exchange)
    except httpx.HTTPError:
        resp = None
    except (SessionUnavailable, LoginFailed):
        if not is_cleaning():
            raise  # a test without its user is skipped by the caller, with the reason
        resp = None  # one object that cannot be reached must not cost the cleanup of the others
    return resp, record(label, session.identity.name, exchange, resp)
