"""Context engine: who owns what (PRD F3 subset, no LLM; task 3.1).

Learns from explicit observations only (ADR-011): responses to requests the
scan sent as each identity. Facts:

* ``self``     — an identity's own identifiers (JWT ``sub``/id claims, ``/me``-style responses).
  ``user_id`` names the one that is its id, or nothing when the sources disagree.
* ``resource`` — an object id and its owner, with basis ``created_by`` (0.9),
  ``owner_field`` (0.8) or ``listed_by`` (0.6).
* ``private``  — see ``privacy.py``. Without it a "BOLA" may just be shared
  data (community posts), so tests use it to decide between ``confirmed`` and ``likely``.
* ``param``    — a path parameter classified as ``user_id`` or ``resource_id``.
* ``edge``     — a value produced by one route is consumed as a parameter of another.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from engines.api_testing import privacy
from engines.api_testing.object_ids import ID_KEYS, safe_segment, scalar_id

OWNER_KEYS = ("UserId", "userId", "user_id", "ownerId", "owner_id", "OwnerId", "customerId", "customer_id",
              "accountId", "account_id", "owner", "author_id", "authorId", "createdBy", "created_by",
              "user", "author")
_ME_PATHS = re.compile(r"/(?:me|whoami|current(?:[-_]?user)?)/?$", re.IGNORECASE)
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
    marked_private: bool = False  # the application's own word for it
    marked_public: bool = False
    maybe_listed: bool = False  # another user is listed a row that may be this object
    content: frozenset[tuple[str, str]] = frozenset()  # its plain fields, to recognise it in another listing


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
    return next((v for k in (*keys, *ID_KEYS) if (v := scalar_id(obj.get(k))) is not None), None)


def _owner_field(obj: dict[str, Any]) -> tuple[str, str] | None:
    for key in OWNER_KEYS:
        value = obj.get(key)
        if isinstance(value, dict):
            value = _id_of(value)
        if value not in (None, ""):
            return key, str(value)
    return None


def _owner_value(obj: dict[str, Any]) -> str | None:
    return found[1] if (found := _owner_field(obj)) else None


def _content(obj: dict[str, Any]) -> frozenset[tuple[str, str]]:
    """The plain fields; the author under one name, since a feed may call it another."""
    owner = _owner_field(obj)
    fields = privacy.fingerprint(obj, (*ID_KEYS, owner[0]) if owner else ID_KEYS)
    return fields | {("@owner", owner[1])} if owner else fields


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
    ids: dict[str, dict[str, int]] = field(default_factory=dict)  # identity → id → best source (0 is best)
    privileged: dict[str, str] = field(default_factory=dict)  # identity → how that is known
    offered: set[tuple[str, str]] = field(default_factory=set)  # objects the application showed to everyone
    shown: dict[str, set[tuple[str, str, frozenset]]] = field(default_factory=dict)  # per identity: (key, id, fields)
    route_status: dict[str, dict[str, int]] = field(default_factory=dict)  # route → identity → status
    refused: set[str] = field(default_factory=set)  # ids from the target that cannot go into a path
    unanswered: list[str] = field(default_factory=list)  # requests of the scan that got no answer
    left_out: dict[str, int] = field(default_factory=dict)  # what a cap cut short → how much
    sampled: dict[str, int] = field(default_factory=dict)  # what was only tried on a few → how many not

    def capped(self, what: str, items: list, cap: int) -> list:
        """``items[:cap]``, remembering how much was left out so the scan can say so."""
        if len(items) > cap:
            self.left_out[what] = self.left_out.get(what, 0) + len(items) - cap
        return items[:cap]

    def sample(self, what: str, items: list, cap: int) -> list:
        """As :meth:`capped`, for a few examples standing for the rest: said, but not a cut-short scan."""
        if len(items) > cap:
            self.sampled[what] = self.sampled.get(what, 0) + len(items) - cap
        return items[:cap]

    def add_id(self, identity: str, value: Any, rank: int) -> None:
        """``value`` as the identity's id; ``rank``: 0 operator, 1 /me, 2 id claim, 3 profile page, 4 subject."""
        if value not in (None, ""):
            self.add_self(identity, value)
            if not safe_segment(str(value)):  # ids are put into paths
                self.refused.add(str(value))
                return
            known = self.ids.setdefault(identity, {})
            known[str(value)] = min(rank, known.get(str(value), rank))

    def user_id(self, identity: str) -> str | None:
        """The identity's id, only when the best source names exactly one. Never a guess."""
        value = self._best_id(identity)
        if value is None or any(self._best_id(i) == value for i in self.ids if i != identity):
            return None  # one value for two users (a widget, a tenant) identifies neither
        return value

    def _best_id(self, identity: str) -> str | None:
        known = self.ids.get(identity, {})
        best = [value for value, rank in known.items() if rank == min(known.values())]
        return best[0] if len(best) == 1 else None

    def _is_theirs(self, identity: str, doc: dict[str, Any]) -> bool:
        """Whether an account or dashboard page is about the user, not about an account or a widget."""
        named = [doc.get("email"), doc.get("username")]
        known = self.self_values.get(identity, set())
        if not known:
            return any(named)
        claimed = [*named, _id_of(doc), doc.get("sub"), doc.get("userId"), doc.get("user_id")]
        return any(str(v) in known for v in claimed if v not in (None, ""))

    def add_self(self, identity: str, *values: Any) -> None:
        self.self_values.setdefault(identity, set()).update(str(v) for v in values if v not in (None, ""))

    def owner_identity(self, owner_value: str) -> str | None:
        holders = [i for i, vals in self.self_values.items() if owner_value in vals]
        return holders[0] if len(holders) == 1 else None

    def _claim(self, collection: str, rid: str, owner: str, basis: str, confidence: float,
               ids: tuple[str, ...] = ()) -> None:
        current = self.resources.get((collection, rid))
        if current is None or confidence > current.confidence:
            self.resources[(collection, rid)] = Resource(collection, rid, owner, basis, confidence, ids=ids or (rid,))

    def observe(self, identity: str, method: str, template: str, path: str, status: int, body: str) -> None:
        """Feed one exchange the scan actually sent."""
        if method == "GET" and "{" not in template:
            self.route_status.setdefault(template, {})[identity] = status
        if not 200 <= status < 300:
            return
        for name, value in param_values(template, path).items():
            self._classify_param(identity, template, name, value)
        doc = _unwrap(_json(body))
        if method == "GET" and SELF_PATHS.search(path) and isinstance(doc, dict):
            if _ME_PATHS.search(path):
                self.add_id(identity, _id_of(doc), 1)
            elif self._is_theirs(identity, doc):
                self.add_id(identity, _id_of(doc), 3)
            self.add_self(identity, doc.get("email"), doc.get("username"))
        collection = collection_of(template)
        keys = self.item_keys.get(collection, ())
        objects = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []
        if method == "GET" and isinstance(doc, list | dict) and "{" not in template:
            self.bodies[(template, identity)] = body
        if method == "GET" and isinstance(doc, list):
            self.listings.setdefault((collection, identity), set()).update(
                i for o in objects if isinstance(o, dict) and (i := _id_of(o, keys)) and safe_segment(i))
        self.shown.setdefault(identity, set()).update(
            (key, _id_of(part) or "", _content(part)) for key, part in privacy.shown_parts(doc, collection))
        for obj in objects:
            if isinstance(obj, dict):
                self._learn_object(identity, method, template, collection, obj, is_list=isinstance(doc, list))

    def _learn_object(self, identity: str, method: str, template: str, collection: str,
                      obj: dict[str, Any], *, is_list: bool) -> None:
        rid = _id_of(obj, self.item_keys.get(collection, ()))
        owner_val = _owner_value(obj)
        content = _content(obj)
        if rid is None:
            return
        if not safe_segment(rid):
            self.refused.add(rid)
            return
        ids = tuple(dict.fromkeys(v for k in ID_KEYS if (v := scalar_id(obj.get(k))) and safe_segment(v)))
        for key, value in obj.items():
            if key in ID_KEYS or key.endswith(("Id", "_id")):
                self.produced.setdefault(str(value), (template, key))
        owner = self.owner_identity(owner_val) if owner_val else None
        if method == "POST" and not is_list:
            self._claim(collection, rid, identity, "created_by", 0.9, ids)
        elif owner:
            self._claim(collection, rid, owner, "owner_field", 0.8, ids)
        elif is_list and identity not in self.privileged:
            # An owner nobody can name: kept only if the listing turns out to be the reader's alone.
            basis, confidence = ("listed_by", 0.6) if owner_val is None else ("listed_only", 0.5)
            self._claim(collection, rid, identity, basis, confidence, ids)
        if claimed := self.resources.get((collection, rid)):
            claimed.marked_private = claimed.marked_private or privacy.marked_private(obj)
            claimed.marked_public = claimed.marked_public or privacy.marked_public(obj)
            claimed.content = claimed.content or content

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
        """Decide who is privileged, then which objects are private to their owner."""
        privacy.decide(self)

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
