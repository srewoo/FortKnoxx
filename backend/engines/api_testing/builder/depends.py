"""Objects a request has to name: one the identity owns, or one the scan creates and removes.

Another identity's id is never used to fill a request, and neither is an object
that only appeared in a listing, which may be shared data.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from urllib.parse import quote

import httpx

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import NotRun, NotRunReason, PreparedRequest, Source
from engines.api_testing.builder.send import Accepted, send_prepared
from engines.api_testing.context import ContextEngine, collection_of
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import is_real_success
from services.api_catalog import normalise

MAX_DEPTH = 3
_OWNED = ("created_by", "owner_field")
_ID_SUFFIX = re.compile(r"(?:_id|Id|ID|id)$")
_MISSING = (404, 410)

# ``(collection address, identity, collections already being created)``
Create = Callable[[str, IdentitySession, tuple[str, ...]], Awaitable[Accepted | NotRun]]
Delete = Callable[[str, IdentitySession], Awaitable[PreparedRequest | NotRun]]


class Resolver:
    def __init__(
        self, catalog: Catalog, context: ContextEngine | None, create: Create, delete: Delete
    ) -> None:
        self.catalog, self.context = catalog, context or ContextEngine()
        self._create, self._delete = create, delete
        self._found: dict[tuple[str, str], str | NotRunReason] = {}
        self.created: list[tuple[IdentitySession, str]] = []
        self.left: list[str] = []  # what stays on the target

    def _collection(self, name: str, template: str) -> str | None:
        """Which collection holds what ``name`` points at."""
        here = normalise(template)
        for producer, _, consumer, parameter in sorted(self.context.edges):
            if parameter == name and normalise(consumer) == here:
                return collection_of(producer)
        if f"{{{name}}}" in template:
            before = template.split(f"{{{name}}}")[0].rstrip("/")
            if before and (self.catalog.has("POST", before) or self._owned_by_any(before)):
                return before
        stem = _ID_SUFFIX.sub("", name)
        return self.catalog.collection_named(stem) if stem and stem != name else None

    def _owned_by_any(self, collection: str) -> bool:
        return any(normalise(r.collection) == normalise(collection) for r in self.context.resources.values())

    def _owned(self, collection: str, who: IdentitySession) -> str | None:
        if "{" in collection:  # which parent an observed child sits under is not recorded
            return None
        return next(
            (r.rid for r in sorted(self.context.resources.values(), key=lambda r: (r.collection, r.rid))
             if normalise(r.collection) == normalise(collection)
             and r.owner == who.identity.name and r.basis in _OWNED),
            None,
        )  # fmt: skip

    async def resolve(
        self, name: str, template: str, who: IdentitySession, chain: tuple[str, ...]
    ) -> str | NotRunReason:
        """The id to put in ``name``, or why there is none. ``chain``: collections being created."""
        collection = self._collection(name, template)
        if collection is None:
            return NotRunReason.UNRESOLVED_DEPENDENCY
        key = (who.identity.name, normalise(collection))
        if key not in self._found:
            found = self._owned(collection, who) or await self._new(collection, who, chain)
            if isinstance(found, NotRunReason) and len(chain) > 1:
                return found  # a cycle or the depth limit here says nothing about a shallower request
            self._found[key] = found
        return self._found[key]

    async def _new(self, collection: str, who: IdentitySession, chain: tuple[str, ...]) -> str | NotRunReason:
        cycle = normalise(collection) in map(normalise, chain)
        if cycle or len(chain) > MAX_DEPTH or not self.catalog.has("POST", collection):
            return NotRunReason.UNRESOLVED_DEPENDENCY
        member = f"{collection}/{{id}}"
        dropping = self.catalog.override("DELETE", member)
        removable = self.catalog.has("DELETE", member) and not (dropping and dropping.excluded)
        override = self.catalog.override("POST", collection)
        if not removable and not (override and override.allow_unremovable):
            return NotRunReason.PARENT_NOT_DELETABLE
        url = f"{self.catalog.base_url}{collection}"
        made = await self._create(url, who, (*chain, collection))
        if not isinstance(made, Accepted) or made.created_id is None:
            return NotRunReason.UNRESOLVED_DEPENDENCY
        item = f"{made.request.url.split('?')[0].rstrip('/')}/{quote(made.created_id, safe='')}"
        if removable:
            self.created.append((who, item))
        else:
            self.left.append(item)
        return made.created_id

    async def cleanup(self) -> list[str]:
        """Delete what was created, newest first. Returns everything that stays."""
        for who, item in reversed(self.created):
            if not await self._removed(who, item):
                self.left.append(item)
        self.created.clear()
        self._found.clear()
        return list(self.left)

    async def _removed(self, who: IdentitySession, item: str) -> bool:
        """True only when the application showed it: a real success, or seen before and missing after."""
        request = await self._delete(item, who)
        if not isinstance(request, PreparedRequest):
            return False
        existed = is_real_success(await self._look(who, item))
        response, _ = await send_prepared(who, request, "cleanup")
        if response is None:
            return False
        if response.status_code not in _MISSING:
            return is_real_success(response)
        if not existed:  # a 404 from a wrong address says nothing about the object
            return False
        after = await self._look(who, item)
        return after is not None and after.status_code in _MISSING

    async def _look(self, who: IdentitySession, item: str) -> httpx.Response | None:
        read = PreparedRequest(method="GET", url=item, shape_source=Source.GENERIC)
        response, _ = await send_prepared(who, read, "cleanup")
        return response
