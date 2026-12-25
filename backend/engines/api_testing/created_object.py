"""One thing the scan created on the target, and the two requests that find and remove it."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx

from engines.api_testing import object_ids
from engines.api_testing.actions import act
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession

logger = logging.getLogger(__name__)
_REJECTED = (400, 405, 409, 413, 415, 422)


def body_of(resp: httpx.Response | None) -> Any:
    try:
        return resp.json() if resp is not None else None
    except ValueError:
        return None


async def _read(session: IdentitySession, url: str) -> httpx.Response | None:
    try:
        resp, _ = await act("read_back", session, "GET", url)
    except Exception:  # noqa: BLE001 - clean-up goes on; an unread address is reported as such
        logger.warning("could not read %s to look for test objects", url, exc_info=True)
        return httpx.Response(405)  # not a request that may yet answer: this address cannot be read
    return resp


async def read_listing(session: IdentitySession, url: str) -> tuple[httpx.Response | None, bool]:
    """``(the collection as session sees it or None, whether it merely did not answer)``; asked twice."""
    for _ in range(2):  # one slow answer must not cost the proof that lets the scan clean up
        resp = await _read(session, url)
        if resp is not None and resp.status_code < 500 and resp.status_code != 429:
            return (resp if resp.status_code < 300 else None), False
    return None, True


def _shows(resp: httpx.Response, made: Made) -> bool:
    """The object itself: a later test may have rewritten every tagged field, so its id counts too."""
    if made.tag.casefold() in resp.text.casefold():
        return True
    record = body_of(resp)
    if isinstance(record, dict) and isinstance(record.get("data"), dict):
        record = record["data"]
    return isinstance(record, dict) and object_ids.id_in(record, made.collection_url) == made.rid


async def item_view(made: Made) -> str:
    """What the object's own address says: ``holds`` it, ``gone``, or ``unknown``."""
    seen: list[int | None] = []
    for session in (made.session, *made.also):
        resp = await _read(session, made.url)
        if resp is not None and resp.status_code == 200 and _shows(resp, made):
            return "holds"
        seen.append(resp.status_code if resp is not None else None)
    return "gone" if any(status in (404, 410) for status in seen) else "unknown"


async def stored_view(made: Made, keys: tuple[str, ...]) -> bool | None:
    """Whether the object at its own address holds the create's marker in a field of its own;
    ``None`` when no record with this id could be read there."""
    seen = None
    for session in (made.session, *made.also):
        resp = await _read(session, made.url)
        if resp is None or resp.status_code != 200:
            continue
        records = object_ids.records_of(body_of(resp), made.collection_url)
        mine = [d for d in records if object_ids.id_in(d, made.collection_url, keys) == made.rid]
        if any(object_ids.own_holds(d, made.tag) for d in mine):
            return True
        if mine:
            seen = False
    return seen


async def delete_as(made: Made, session: IdentitySession) -> str:
    """``deleted``, ``not_found`` or ``kept`` (with the reason on ``made``)."""
    from engines.api_testing.proof import is_real_success

    try:
        resp, _ = await act("cleanup", session, "DELETE", made.url)
        if resp is None:  # one more try: a single slow answer must not leave data behind
            resp, _ = await act("cleanup", session, "DELETE", made.url)
    except Exception as exc:  # noqa: BLE001 - one failed delete must not stop the others; it is listed
        made.failure = f"the delete failed: {type(exc).__name__}"
        return "kept"
    if resp is None:
        made.failure = "the delete was not answered"
        return "kept"
    made.failure = f"the delete was answered with HTTP {resp.status_code}"
    if resp.status_code in (404, 410):
        return "not_found"
    return "deleted" if is_real_success(resp) else "kept"


async def delete_by_any(made: Made) -> list[str]:
    """Ask as each identity that may delete it, until one succeeds."""
    answers = []
    for session in (made.session, *made.also):
        answers.append(await delete_as(made, session))
        if answers[-1] == "deleted":
            break
    return answers


@dataclass(eq=False)
class Made:
    """One object the scan created, or may have created."""

    session: IdentitySession
    collection_url: str
    tag: str
    rid: str = ""
    record: dict[str, Any] = field(default_factory=dict)
    elevated: str = ""  # privileged values it holds, or may hold
    also: tuple[IdentitySession, ...] = ()  # who else may see or delete it (the named owner)
    failure: str = ""
    accepted: bool = False  # the application confirmed the create, though no id is known yet
    before: Any = None  # what the collection listed immediately before the create (``Listed``)
    was_listed: bool = False  # a listing showed it before the delete, so its absence means something
    unproven: bool = False  # deleted, and the object's own address could not show it is gone

    @property
    def url(self) -> str:
        return f"{self.collection_url}/{quote(self.rid, safe=':@!$&()*+,;=-._~')}"

    def entry(self, method: str, url: str, object_id: str | None, reason: str) -> dict[str, Any]:
        out: dict[str, Any] = {"method": method, "url": url, "object_id": object_id, "reason": reason}
        return {**out, "elevated": self.elevated} if self.elevated else out


@dataclass
class Creation:
    made: Made | None
    resp: httpx.Response | None
    steps: list[Step]
    why: str = ""  # why there is no usable object; empty when there is one
    refused: bool = False  # the application turned the create down: an answer, not a broken test

    @property
    def rid(self) -> str | None:
        return self.made.rid if self.made else None

    @property
    def undecided(self) -> str:
        """Why an attack that needed this create decided nothing; empty when it did decide."""
        return "" if self.made or self.refused else self.why


def refusal(resp: httpx.Response) -> str:
    """Why an answered create made nothing; empty when the application accepted it."""
    from engines.api_testing.proof import is_real_success

    if is_real_success(resp) or 300 <= resp.status_code < 400:
        return ""
    if resp.status_code in _REJECTED or resp.status_code < 300:
        return f"not run: the application rejected the test body (HTTP {resp.status_code})"
    return f"not run: the application refused the create (HTTP {resp.status_code})"
