"""In-memory Motor stand-in for route tests of the SIE gap-closure features.

Supports the subset of Mongo the new routes use: dotted keys, $in/$nin/$ne,
range operators, $exists, $or, $set/$push/$inc updates, sort/skip/limit.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any

_MISSING = object()


def _get(doc: dict[str, Any], dotted: str) -> Any:
    cur: Any = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _cond(actual: Any, expected: Any) -> bool:
    if not isinstance(expected, dict) or not any(k.startswith("$") for k in expected):
        if isinstance(actual, list) and not isinstance(expected, list):
            return expected in actual
        return expected is None if actual is _MISSING else actual == expected
    for op, val in expected.items():
        present = actual is not _MISSING
        if op == "$in" and not (present and (actual in val or (isinstance(actual, list) and set(actual) & set(val)))):
            return False
        if op == "$nin" and present and actual in val:
            return False
        if op == "$ne" and present and actual == val:
            return False
        if op == "$exists" and present != bool(val):
            return False
        if op in {"$lt", "$lte", "$gt", "$gte"}:
            if not present or actual is None:
                return False
            ok = {"$lt": actual < val, "$lte": actual <= val, "$gt": actual > val, "$gte": actual >= val}[op]
            if not ok:
                return False
    return True


def matches(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, expected in query.items():
        if key == "$or":
            if not any(matches(doc, sub) for sub in expected):
                return False
        elif key == "$and":
            if not all(matches(doc, sub) for sub in expected):
                return False
        elif not _cond(_get(doc, key), expected):
            return False
    return True


def _set(doc: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    for part in parts[:-1]:
        doc = doc.setdefault(part, {})
    doc[parts[-1]] = value


class MemCursor:
    def __init__(self, docs: list[dict[str, Any]]):
        self._docs = docs
        self._sort: list[tuple[str, int]] = []
        self._skip = 0
        self._limit: int | None = None

    def sort(self, key: str | list, direction: int = 1) -> MemCursor:
        self._sort = key if isinstance(key, list) else [(key, direction)]
        return self

    def skip(self, n: int) -> MemCursor:
        self._skip = n
        return self

    def limit(self, n: int) -> MemCursor:
        self._limit = n
        return self

    async def __aiter__(self):
        for doc in await self.to_list():
            yield doc

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        out = list(self._docs)
        for key, direction in reversed(self._sort):
            out.sort(
                key=lambda d: (_get(d, key) is _MISSING, _get(d, key) if _get(d, key) is not _MISSING else 0),
                reverse=direction == -1,
            )
        out = out[self._skip :]
        if self._limit:
            out = out[: self._limit]
        return out[:length] if length else out


class MemCollection:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def _matched(self, query: dict[str, Any] | None) -> list[dict[str, Any]]:
        return [d for d in self.docs if matches(d, query or {})]

    def find(self, query: dict[str, Any] | None = None, projection=None) -> MemCursor:
        hidden = [k for k, v in (projection or {}).items() if v == 0 and k != "_id"]
        docs = [copy.deepcopy(d) for d in self._matched(query)]
        for d in docs:
            for key in hidden:
                d.pop(key, None)
        return MemCursor(docs)

    async def find_one(self, query: dict[str, Any], projection=None, sort=None) -> dict[str, Any] | None:
        found = await self.find(query, projection).sort(sort or []).to_list(1)
        return found[0] if found else None

    async def insert_one(self, doc: dict[str, Any]) -> SimpleNamespace:
        self.docs.append(copy.deepcopy(doc))
        return SimpleNamespace(inserted_id=doc.get("id"))

    async def insert_many(self, docs: list[dict[str, Any]]) -> None:
        for d in docs:
            self.docs.append(copy.deepcopy(d))

    @staticmethod
    def _apply(doc: dict[str, Any], update: dict[str, Any]) -> None:
        for key, val in update.get("$set", {}).items():
            _set(doc, key, copy.deepcopy(val))
        for key, val in update.get("$push", {}).items():
            current = _get(doc, key)
            _set(doc, key, ([] if current is _MISSING else current) + [copy.deepcopy(val)])
        for key, val in update.get("$inc", {}).items():
            current = _get(doc, key)
            _set(doc, key, (0 if current is _MISSING else current) + val)

    async def update_one(self, query, update, upsert: bool = False) -> SimpleNamespace:
        for d in self.docs:
            if matches(d, query):
                self._apply(d, update)
                return SimpleNamespace(matched_count=1, modified_count=1)
        if upsert:  # Mongo semantics: seed from the query's equality fields, then apply
            doc = {k: v for k, v in query.items() if not k.startswith("$") and not isinstance(v, dict)}
            self._apply(doc, update)
            self.docs.append(doc)
            return SimpleNamespace(matched_count=0, modified_count=0, upserted_id=id(doc))
        return SimpleNamespace(matched_count=0, modified_count=0)

    async def update_many(self, query, update) -> SimpleNamespace:
        hits = self._matched(query)
        for d in hits:
            self._apply(d, update)
        return SimpleNamespace(matched_count=len(hits), modified_count=len(hits))

    async def find_one_and_update(self, query, update, projection=None, return_document=None, sort=None):
        for d in self.docs:
            if matches(d, query):
                self._apply(d, update)
                return copy.deepcopy(d)
        return None

    async def delete_one(self, query) -> SimpleNamespace:
        for i, d in enumerate(self.docs):
            if matches(d, query):
                del self.docs[i]
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)

    async def delete_many(self, query) -> SimpleNamespace:
        before = len(self.docs)
        self.docs = [d for d in self.docs if not matches(d, query)]
        return SimpleNamespace(deleted_count=before - len(self.docs))

    async def create_index(self, keys, **kwargs) -> None:
        """Indexes change speed, not results."""

    async def count_documents(self, query) -> int:
        return len(self._matched(query))


class MemDB:
    """Attribute access creates collections on demand, like Motor."""

    def __init__(self) -> None:
        self._cols: dict[str, MemCollection] = {}

    def __getattr__(self, name: str) -> MemCollection:
        if name.startswith("_"):
            raise AttributeError(name)
        return self._cols.setdefault(name, MemCollection())

    def __getitem__(self, name: str) -> MemCollection:
        return getattr(self, name)


async def _bulk_write(self: MemCollection, ops: list[Any], ordered: bool = True) -> SimpleNamespace:
    """Applies pymongo UpdateOne requests (reads their private filter/doc)."""
    for op in ops:
        await self.update_one(op._filter, op._doc)
    return SimpleNamespace(modified_count=len(ops))


MemCollection.bulk_write = _bulk_write  # type: ignore[attr-defined]


async def _bulk_update(self: MemCollection, updates: list[tuple[dict, dict]]) -> None:
    """TenantCollection's scoped bulk update, for tests that use an unscoped MemDB."""
    for query, update in updates:
        await self.update_one(query, update)


MemCollection.bulk_update = _bulk_update  # type: ignore[attr-defined]
