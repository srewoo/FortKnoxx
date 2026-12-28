"""Everything a scan creates on the target, so that it can be found again and deleted.

One ledger per HTTP client, which is one per scan. A create is written down
*before* it is sent: an answer that never arrives, or a cancel between the two,
must not leave an object nobody knows about. The object is then identified from
the answer, the ``Location`` header or the collection's listing. When none of
them names it, nothing further is created in that collection.

``sweep`` deletes whatever is still there and checks the listings again; what
it could not remove is reported with the method, URL and object id.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from engines.api_testing import built, listed_before, listing, object_ids
from engines.api_testing.actions import act
from engines.api_testing.created_object import (
    Creation,
    Made,
    body_of,
    delete_by_any,
    item_view,
    read_listing,
    refusal,
)
from engines.api_testing.egress import EgressBlocked, cleanup_window
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession

logger = logging.getLogger(__name__)
_PLACEHOLDER = "fortknoxx-probe"
_UNIDENTIFIED = (
    "not run: the application accepted a create, but the new object could not be identified (no id in the "
    "answer, none in the Location header, none in the listing), so nothing more is created here"
)
_UNSAFE_ID = "not run: the application returned an id that cannot be used in a path"
_OLD_ID = "not run: the application answered with the id of an object that existed before the scan's create"
_NOT_OURS = (
    "not run: the id could not be shown to be the new object (absent from the full listing before the create, "
    "and holding the scan's marker after it), so it was not touched"
)
_UNANSWERED_MADE = (
    "the create was not answered with success, so the object holding its marker was not deleted"
)
_OTHER_COPY = "holds the scan's marker at another address than the one the create was proven to have made"
_SILENT_LISTING = "not run: the new object could not be identified because the listing did not answer"
_STILL = "still listed or readable after the application confirmed the delete"
_NO_PROOF = "the application confirmed the delete, but nothing can show that the object is gone"
_MAX_SHOWN = 200


class CreatedObjects:
    def __init__(self) -> None:
        self.live: list[Made] = []
        self.pending: list[Made] = []  # sent, and not known to have failed
        self.deleted: list[Made] = []  # deleted, listing not looked at since
        self.unremovable: list[dict[str, Any]] = []  # nothing to send a DELETE to
        self.blocked: dict[str, str] = {}  # collection URL -> why nothing more is created there
        self.item_keys: dict[str, tuple[str, ...]] = {}  # collection path -> what its item route takes
        self.silent: set[str] = set()  # collections whose listing already failed to answer once
        self.factory: Any = None  # ADR-023: set for a scan whose creates and updates are built

    def keys_for(self, collection_url: str) -> tuple[str, ...]:
        path = urlsplit(collection_url).path.rstrip("/")
        return next((k for c, k in self.item_keys.items() if path.endswith(c)), ())

    async def create(
        self,
        label: str,
        session: IdentitySession,
        collection_url: str,
        body: dict[str, Any],
        *,
        tag: str = "",
        also: tuple[IdentitySession, ...] = (),
        elevated: str = "",
    ) -> Creation:
        url = collection_url.rstrip("/")
        if why := self.blocked.get(url):
            return Creation(None, None, [], why)
        before = await listed_before.take(url, (session, *also), self.keys_for(url))
        tag = tag or f"{_PLACEHOLDER}-{secrets.token_hex(4)}"
        body = {k: tag if v == _PLACEHOLDER else v for k, v in body.items()}
        made = Made(session, url, tag, elevated=elevated, also=also, before=before)
        self.pending.append(made)
        if self.factory is not None and (done := await built.create(self, made, body)) is not None:
            return done
        try:
            resp, step = await act(label, session, "POST", url, body)
        except EgressBlocked:
            self.pending.remove(made)  # refused here: nothing was sent
            raise
        if resp is None or resp.status_code >= 500:
            return await self._unanswered(made, resp, step)
        if why := refusal(resp):
            self.pending.remove(made)
            return Creation(None, resp, [step], why, refused=True)
        return await self._identify(made, resp, step)

    async def _unanswered(self, made: Made, resp: httpx.Response | None, step: Step) -> Creation:
        status = f"HTTP {resp.status_code}" if resp is not None else "no answer"
        why = f"not run: the create failed ({status})"
        rid, readable, _ = await self._search(made)
        if rid:
            self._leave(made, rid, _UNANSWERED_MADE)  # no success answer, so never deleted
        elif readable and resp is not None:
            self.pending.remove(made)  # an error answer, and the listing does not have it
        return Creation(None, resp, [step], why)

    async def _identify(self, made: Made, resp: httpx.Response, step: Step) -> Creation:
        url, keys = made.collection_url, self.keys_for(made.collection_url)
        made.record = object_ids.record_of(body_of(resp), url, made.tag, keys)
        rid = object_ids.id_in(made.record, url, keys)
        rid = rid or object_ids.id_from_location(resp.headers.get("location", ""), url)
        if not rid:
            rid, readable, silent = await self._search(made)
            if not rid and silent and not readable and url not in self.silent:
                self.silent.add(url)
                made.accepted = True  # stays pending: the sweep looks again
                return Creation(None, resp, [step], _SILENT_LISTING)
        why = await self._why_not_ours(made, rid)
        if not why:
            self._keep(made, rid)
            return Creation(made, resp, [step])
        self._give_up(made, rid, why)
        return Creation(None, resp, [step], why)

    async def _why_not_ours(self, made: Made, rid: str | None) -> str:
        """Why the object at ``rid`` may not be written to or deleted; empty when both proofs hold:
        it was not there before this create, and reading it back shows the create's marker."""
        keys = self.keys_for(made.collection_url)
        if not rid:
            return _UNIDENTIFIED
        if rid in made.before.ids:
            return _OLD_ID
        if not object_ids.safe_segment(rid):
            return _UNSAFE_ID
        made.rid = rid
        return "" if await listed_before.both_proofs(made, keys) else _NOT_OURS

    def _give_up(self, made: Made, rid: str | None, why: str) -> None:
        """An accepted create whose object cannot be used: listed, and nothing more is made there."""
        self.blocked[made.collection_url] = why
        self._leave(made, rid, why.split(": ", 1)[1])

    def _leave(self, made: Made, rid: str | None, reason: str) -> None:
        """Record where test data may be, without ever sending anything there."""
        self.pending.remove(made)
        usable = rid is not None and object_ids.safe_segment(rid)
        made.rid = rid if usable else ""
        method, url = ("DELETE", made.url) if usable else ("POST", made.collection_url)
        self.unremovable.append(made.entry(method, url, rid[:_MAX_SHOWN] if rid else None, reason))

    def _keep(self, made: Made, rid: str) -> None:
        made.rid = rid
        self.pending.remove(made)
        self.live.append(made)

    async def _search(
        self, made: Made, seen: dict[tuple[str, str], Any] | None = None
    ) -> tuple[str | None, bool, bool]:
        """``(id listed with this create's tag, whether a listing was read, whether one did not answer)``.

        ``seen`` holds listings already read, so one look serves every object of a collection.
        """
        url, readable, silent = made.collection_url, False, False
        old = frozenset(made.before.ids)
        for session in (made.session, *made.also):
            key = (url, session.identity.name)
            if seen is not None and key in seen:
                doc = seen[key]
            else:
                resp, failed = await read_listing(session, url)
                doc = listing.parsed(resp)
                silent = silent or failed
            if seen is not None:
                seen[key] = doc
            keys = self.keys_for(url)
            readable = readable or listing.records(doc, url, keys) is not None  # else no proof of absence
            if rid := object_ids.tagged_row_id(doc, url, made.tag, keys, existing=old):
                return rid, True, silent
        return None, readable, silent

    async def stored(self, creation: Creation) -> dict[str, Any]:
        """The object as the application holds it: from the create answer, else read back."""
        made = creation.made
        if made is None:
            return {}
        if set(made.record) - {*object_ids.ID_KEYS, "message", "success", "status", "ok"}:
            return made.record
        resp, _ = await act("read_back", made.session, "GET", made.url)
        doc = body_of(resp) if resp is not None and resp.status_code < 300 else None
        keys = self.keys_for(made.collection_url)
        return object_ids.record_of(doc, made.collection_url, made.tag, keys) or made.record

    async def remove(self, made: Made) -> bool:
        """Delete one object; ``False`` leaves it on the list with the reason."""
        if made not in self.live:
            return True
        with cleanup_window():
            # A route with no GET answers 404 for everything, so only a change proves a privileged object gone.
            was_readable = bool(made.elevated) and await item_view(made) == "holds"
            if made.elevated and not was_readable:
                seen: dict[tuple[str, str], Any] = {}
                await self._search(made, seen)
                made.was_listed = self._listed_again(made, seen)
            answers = await delete_by_any(made)
            view = await item_view(made) if "deleted" in answers else ""
        # "Not found" for the creator proves little when someone else may own it and they could not delete it.
        if "deleted" not in answers and set(answers) != {"not_found"}:
            logger.warning("could not delete %s: %s", made.url, made.failure)
            return False
        if view == "holds":
            made.failure = _STILL
            return False
        made.unproven = view == "unknown" or (view == "gone" and bool(made.elevated) and not was_readable)
        self.live.remove(made)
        self.deleted.append(made)
        return True

    async def discard(self, objects: Iterable[Made]) -> list[Made]:
        """Delete these, privileged ones first; return the ones still there."""
        newest_first = list(objects)[::-1]
        newest_first.sort(key=lambda m: not m.elevated)  # stable: privileged ones lead, newest first
        return [m for m in newest_first if not await self.remove(m)]

    async def sweep(self) -> list[dict[str, Any]]:
        """Delete everything still there and look again; return what is left."""
        with cleanup_window():
            for made in list(self.pending):
                await self._settle(made)
            await self.discard(self.live)
            await self._verify()
        for entry in self.left():  # also when a stop or a cancel means no summary will carry it
            logger.warning(
                "test data may be left on the target: %(method)s %(url)s (id %(object_id)s)", entry
            )
        return self.left()

    async def _settle(self, made: Made) -> None:
        """A create whose object was still unknown: one more look in the listing."""
        rid, readable, _ = await self._search(made)
        if rid and not made.accepted:
            self._leave(made, rid, _UNANSWERED_MADE)
        elif rid and not (why := await self._why_not_ours(made, rid)):
            self._keep(made, rid)
        elif rid or (readable and made.accepted):
            self._give_up(made, rid, why if rid else _UNIDENTIFIED)
        elif readable:
            self.pending.remove(made)

    async def _verify(self) -> None:
        """A delete that was answered but did nothing, or hit the wrong id, shows in the listing."""
        checked, self.deleted = self.deleted, []
        seen: dict[tuple[str, str], Any] = {}
        for made in checked:
            rid, readable, _ = await self._search(made, seen)
            if rid is not None and rid != made.rid and object_ids.safe_segment(rid):
                url = f"{made.collection_url}/{quote(rid, safe='')}"  # not proven ours: not deleted
                self.unremovable.append(made.entry("DELETE", url, rid, _OTHER_COPY))
            elif rid is not None or self._listed_again(made, seen):
                # Not deleted again: a later test may have rewritten it, and an id can be reused.
                made.failure = _STILL
                self.live.append(made)
            elif made.elevated and made.unproven and not (readable and made.was_listed):
                self.unremovable.append(made.entry("DELETE", made.url, made.rid, _NO_PROOF))
        self.deleted = []

    def _listed_again(self, made: Made, seen: dict[tuple[str, str], Any]) -> bool:
        url, keys = made.collection_url, self.keys_for(made.collection_url)
        return any(made.rid in listing.row_ids(seen.get((url, s.identity.name)), url, keys)
                   for s in (made.session, *made.also))  # fmt: skip

    def left(self) -> list[dict[str, Any]]:
        """What the scan may have left on the target."""
        out = [m.entry("DELETE", m.url, m.rid, m.failure or "not deleted") for m in self.live]
        unsure = "a create was not answered and no listing can show whether it made an object"
        silent = "the application accepted a create and the listing did not answer, so the object is unknown"
        out += [
            m.entry("POST", m.collection_url, None, silent if m.accepted else unsure) for m in self.pending
        ]
        return out + list(self.unremovable)


def created_by(client: httpx.AsyncClient) -> CreatedObjects:
    """The ledger of this client's scan."""
    ledger = getattr(client, "_fortknoxx_created", None)
    if ledger is None:
        ledger = CreatedObjects()
        client._fortknoxx_created = ledger  # type: ignore[attr-defined]
    return ledger
