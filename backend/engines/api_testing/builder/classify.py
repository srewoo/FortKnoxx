"""What an answer says about a legitimate request, and the id of what it created."""

from __future__ import annotations

import re
from collections.abc import Sequence
from enum import StrEnum
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from engines.api_testing.context import ID_KEYS
from engines.api_testing.proof import is_real_success

_WRAPPERS = ("data", "result")
_MAX_ID = 200
_UNSAFE_ID = re.compile(r"[/\\?#%\x00-\x1f\x7f]")


class Outcome(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    UNSUPPORTED_TYPE = "unsupported_type"
    CONFLICT = "conflict"
    NOT_AUTHORISED = "not_authorised"
    DEPENDENCY = "dependency"
    BUDGET = "budget"
    SERVER_ERROR = "server_error"
    REDIRECTED = "redirected"
    NO_RESPONSE = "no_response"
    REFUSED = "refused"  # anything else: not accepted, and nothing to repair


_BY_STATUS = {
    400: Outcome.REJECTED,
    422: Outcome.REJECTED,
    415: Outcome.UNSUPPORTED_TYPE,
    401: Outcome.NOT_AUTHORISED,
    403: Outcome.NOT_AUTHORISED,
    409: Outcome.CONFLICT,
    429: Outcome.BUDGET,
}


def classify(resp: httpx.Response | None, template: str) -> Outcome:
    if resp is None:
        return Outcome.NO_RESPONSE
    if 200 <= resp.status_code < 300:
        # A 2xx that carries an error is a refusal.
        return Outcome.ACCEPTED if is_real_success(resp) else Outcome.REJECTED
    if 300 <= resp.status_code < 400:
        return Outcome.REDIRECTED
    if resp.status_code == 404 and "{" in template:
        return Outcome.DEPENDENCY
    if resp.status_code >= 500:
        return Outcome.SERVER_ERROR
    return _BY_STATUS.get(resp.status_code, Outcome.REFUSED)


def _safe_id(value: Any) -> str | None:
    """An id goes into the address that cleanup deletes: it must stay one path segment."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return None
    text = str(value)
    if not text or len(text) > _MAX_ID or text in (".", "..") or _UNSAFE_ID.search(text):
        return None
    return text


def _named_after(key: str, collection_url: str) -> bool:
    """``project`` or ``projects`` for an object returned by ``/api/projects``."""
    last = urlsplit(collection_url).path.rstrip("/").rsplit("/", 1)[-1].lower()
    ones = {last, last.removesuffix("s"), last.removesuffix("es")}
    return key.lower() in ones | {f"{last.removesuffix('ies')}y"}


def _from_body(resp: httpx.Response, collection_url: str, keys: Sequence[str]) -> str | None:
    """The object's own id first. Another object inside the answer can be an existing record."""
    try:
        doc = resp.json()
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    wanted = (*keys, *ID_KEYS)
    if any(key in doc for key in wanted):
        inside = [doc]
    else:
        inside = [doc[k] for k in _WRAPPERS if isinstance(doc.get(k), dict)]
        if not inside and len(doc) == 1:
            inside = [v for k, v in doc.items() if isinstance(v, dict) and _named_after(k, collection_url)]
    found = (_safe_id(obj.get(key)) for obj in inside for key in wanted)
    return next((rid for rid in found if rid is not None), None)


def redirected_to(resp: httpx.Response, collection_url: str) -> str | None:
    """The last segment of ``Location``, only when it names a member of this collection."""
    header = resp.headers.get("location")
    if not header:
        return None
    mine = urlsplit(collection_url.rstrip("/"))
    there = urlsplit(urljoin(f"{collection_url.rstrip('/')}/", header))
    prefix = f"{mine.path}/"
    if (there.scheme, there.netloc) != (mine.scheme, mine.netloc) or not there.path.startswith(prefix):
        return None
    return _safe_id(there.path.removeprefix(prefix).rstrip("/"))


def created_id(resp: httpx.Response, collection_url: str, keys: Sequence[str] = ()) -> str | None:
    """``keys``: the names the item route is addressed by (``context.natural_keys``).

    None when body and ``Location`` disagree: deleting either could remove somebody else's record.
    """
    body, header = _from_body(resp, collection_url, keys), redirected_to(resp, collection_url)
    if body is not None and header is not None and body != header:
        return None
    return body or header
