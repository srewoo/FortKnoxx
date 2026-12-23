"""Context engine: who owns what (PRD F3 subset, no LLM; task 3.1).

Learns from explicit observations only (ADR-011): responses to requests the
scan sent as each identity. Facts:

* ``self``     — an identity's own identifiers (JWT ``sub``/id claims, ``/me``-style responses).
* ``resource`` — an object id and its owner, with basis ``created_by`` (0.9),
  ``owner_field`` (0.8) or ``listed_by`` (0.6).
* ``private``  — the owner's listing of a collection contains the object and
  another identity's listing of the same collection does not. Without this,
  a "BOLA" may just be shared data (community posts) — tests use it to
  decide between ``confirmed`` and ``likely``.
* ``param``    — a path parameter classified as ``user_id`` or ``resource_id``.
* ``edge``     — a value produced by one route is consumed as a parameter of another.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

OWNER_KEYS = ("UserId", "userId", "user_id", "ownerId", "owner_id", "OwnerId", "customerId", "customer_id",
              "accountId", "account_id", "owner", "author_id", "authorId", "createdBy", "created_by",
              "user", "author")
ID_KEYS = ("id", "_id", "uuid", "Id", "ID")
SELF_PATHS = re.compile(r"/(?:me|whoami|current(?:[-_]?user)?|profile|account|dashboard)/?$", re.IGNORECASE)
_PARAM = re.compile(r"\{([^}]+)\}")


@dataclass(frozen=True)
class Fact:
    kind: str
    subject: str
    value: str
    identity: str | None
    basis: str
    confidence: float


@dataclass
class Resource:
    collection: str
    rid: str
    owner: str
    basis: str
    confidence: float
    private: bool | None = None
    ids: tuple[str, ...] = ()  # every identifier the object carries (id, uuid): routes differ in which they take


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _unwrap(doc: Any) -> Any:
    while isinstance(doc, dict) and len(doc) <= 3:
        inner = next((doc[k] for k in ("data", "result", "results", "items", "user") if k in doc), None)
        if inner is None:
            break
        doc = inner
    return _wrapped_list(doc)


def _wrapped_list(doc: Any) -> Any:
    """``{"books": [{…}], "total": 2}`` is a listing whatever its key is called."""
    if not isinstance(doc, dict) or len(doc) > 4 or _id_of(doc) is not None:
        return doc
    lists = [v for v in doc.values() if isinstance(v, list) and v and all(isinstance(o, dict) for o in v)]
    others = [v for v in doc.values() if isinstance(v, dict | list) and v not in lists]
    return lists[0] if len(lists) == 1 and not others else doc


def _id_of(obj: dict[str, Any], keys: tuple[str, ...] = ()) -> str | None:
    """``keys``: names the item route uses, such as ``slug``; they win over a generic ``id``."""
    found = (obj.get(k) for k in (*keys, *ID_KEYS))
    return next((str(v) for v in found if isinstance(v, str | int) and v != ""), None)


def _owner_value(obj: dict[str, Any]) -> str | None:
    for key in OWNER_KEYS:
        value = obj.get(key)
        if isinstance(value, dict):
            value = _id_of(value)
        if value not in (None, ""):
            return str(value)
    return None


def collection_of(template: str) -> str:
    """``/api/x/{id}`` → ``/api/x``; a collection template maps to itself."""
    return re.sub(r"/\{[^}]+\}$", "", template.rstrip("/")) or "/"


def natural_keys(templates: Iterable[str]) -> dict[str, tuple[str, ...]]:
    """Collection to the property its item route is addressed by: ``/books/{title}`` gives ``title``."""
    out: dict[str, tuple[str, ...]] = {}
    for template in sorted(set(templates)):
        match = re.search(r"/\{([^}]+)\}/?$", template)
        if match and match.group(1) not in ID_KEYS:
            collection = collection_of(template)
            out[collection] = (*out.get(collection, ()), match.group(1))
    return out


def param_values(template: str, path: str) -> dict[str, str]:
    names = _PARAM.findall(template)
    regex = "^" + _PARAM.sub("([^/]+)", re.escape(template).replace(r"\{", "{").replace(r"\}", "}")) + "/?$"
    match = re.match(regex, path)
    return dict(zip(names, match.groups(), strict=False)) if match else {}


@dataclass
class ContextEngine:
    self_values: dict[str, set[str]] = field(default_factory=dict)
    resources: dict[tuple[str, str], Resource] = field(default_factory=dict)
    listings: dict[tuple[str, str], set[str]] = field(default_factory=dict)  # (collection, identity) → ids
    params: dict[tuple[str, str], str] = field(default_factory=dict)
    produced: dict[str, tuple[str, str]] = field(default_factory=dict)  # value → (template, key)
    edges: set[tuple[str, str, str, str]] = field(default_factory=set)
    item_keys: dict[str, tuple[str, ...]] = field(default_factory=dict)  # see natural_keys
    bodies: dict[tuple[str, str], str] = field(default_factory=dict)  # (route, identity) → JSON received

    def add_self(self, identity: str, *values: Any) -> None:
        self.self_values.setdefault(identity, set()).update(str(v) for v in values if v not in (None, ""))

    def owner_identity(self, owner_value: str) -> str | None:
        return next((i for i, vals in self.self_values.items() if owner_value in vals), None)

    def _claim(self, collection: str, rid: str, owner: str, basis: str, confidence: float,
               ids: tuple[str, ...] = ()) -> None:
        current = self.resources.get((collection, rid))
        if current is None or confidence > current.confidence:
            self.resources[(collection, rid)] = Resource(collection, rid, owner, basis, confidence, ids=ids or (rid,))

    def observe(self, identity: str, method: str, template: str, path: str, status: int, body: str) -> None:
        """Feed one exchange the scan actually sent."""
        if not 200 <= status < 300:
            return
        for name, value in param_values(template, path).items():
            self._classify_param(identity, template, name, value)
        doc = _unwrap(_json(body))
        if method == "GET" and SELF_PATHS.search(path) and isinstance(doc, dict):
            self.add_self(identity, _id_of(doc), doc.get("email"), doc.get("username"))
        collection = collection_of(template)
        keys = self.item_keys.get(collection, ())
        objects = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []
        if method == "GET" and isinstance(doc, list | dict) and "{" not in template:
            self.bodies[(template, identity)] = body
        if method == "GET" and isinstance(doc, list):
            self.listings.setdefault((collection, identity), set()).update(
                i for o in objects if isinstance(o, dict) and (i := _id_of(o, keys)))
        for obj in objects:
            if isinstance(obj, dict):
                self._learn_object(identity, method, template, collection, obj, is_list=isinstance(doc, list))

    def _learn_object(self, identity: str, method: str, template: str, collection: str,
                      obj: dict[str, Any], *, is_list: bool) -> None:
        rid = _id_of(obj, self.item_keys.get(collection, ()))
        if rid is None:
            return
        ids = tuple(dict.fromkeys(str(obj[k]) for k in ID_KEYS if isinstance(obj.get(k), str | int) and obj[k] != ""))
        for key, value in obj.items():
            if key in ID_KEYS or key.endswith(("Id", "_id")):
                self.produced.setdefault(str(value), (template, key))
        owner_val = _owner_value(obj)
        owner = self.owner_identity(owner_val) if owner_val else None
        if method == "POST" and not is_list:
            self._claim(collection, rid, identity, "created_by", 0.9, ids)
        elif owner:
            self._claim(collection, rid, owner, "owner_field", 0.8, ids)
        elif is_list and owner_val is None:
            self._claim(collection, rid, identity, "listed_by", 0.6, ids)

    def _classify_param(self, identity: str, template: str, name: str, value: str) -> None:
        if value in self.self_values.get(identity, set()):
            self.params[(template, name)] = "user_id"
        elif any(r.rid == value for r in self.resources.values()):
            self.params.setdefault((template, name), "resource_id")
        if value in self.produced:
            producer, key = self.produced[value]
            if producer != template:
                self.edges.add((producer, key, template, name))

    def finalize(self) -> None:
        """Decide privacy from per-identity listings of the same collection."""
        identities = {i for _, i in self.listings}
        for res in self.resources.values():
            mine = self.listings.get((res.collection, res.owner))
            others = [self.listings[(res.collection, i)] for i in identities - {res.owner}
                      if (res.collection, i) in self.listings]
            if mine is not None and res.rid in mine and others:
                res.private = all(res.rid not in o for o in others)
            elif others and any(res.rid in o for o in others):
                res.private = False

    def owned(self, identity: str) -> list[Resource]:
        return [r for r in self.resources.values() if r.owner == identity]

    def facts(self) -> list[Fact]:
        out = [Fact("self", i, v, i, "jwt_or_me", 0.9) for i, vals in self.self_values.items() for v in sorted(vals)]
        out += [Fact("resource", f"{r.collection}/{r.rid}", r.owner, r.owner, r.basis, r.confidence)
                for r in self.resources.values()]
        out += [Fact("private", f"{r.collection}/{r.rid}", str(r.private), r.owner, "listing_diff", 0.8)
                for r in self.resources.values() if r.private is not None]
        out += [Fact("param", f"{t}:{n}", c, None, "observed_values", 0.7) for (t, n), c in self.params.items()]
        out += [Fact("edge", f"{p}.{k}", f"{c}:{n}", None, "value_flow", 0.7) for p, k, c, n in sorted(self.edges)]
        return out
