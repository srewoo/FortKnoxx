"""Abstract values for the intraprocedural dataflow verifier.

Three-valued taint so the verifier can *fail open*:

* ``CLEAN``   — provably not attacker-controlled (literals, constants, values
                built only from clean inputs, or passed through a sanitizer).
* ``TAINTED`` — may carry attacker-controlled data from a modelled source.
* ``UNKNOWN`` — origin not modelled (class fields, non-request parameters,
                unsupported syntax). A finding is only ever *refuted* when
                every sink input is CLEAN, so UNKNOWN always keeps it.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import IntEnum
from typing import Any


class _NoConst:
    """Sentinel: value is not a compile-time constant.

    WHY a class: environments are deep-copied at every branch, and
    ``copy.deepcopy(object())`` returns a NEW object, so an ``is NO_CONST``
    check silently failed after any ``if`` -> tainted values were treated as
    constants and folded away (real SQLi refuted on Juliet). This survives
    copy/deepcopy/pickle as the same instance.
    """

    _instance: _NoConst | None = None

    def __new__(cls) -> _NoConst:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __copy__(self) -> _NoConst:
        return self

    def __deepcopy__(self, memo: dict) -> _NoConst:
        return self

    def __reduce__(self) -> str:
        return "NO_CONST"

    def __repr__(self) -> str:
        return "NO_CONST"


NO_CONST = _NoConst()


class Taint(IntEnum):
    CLEAN = 0
    UNKNOWN = 1
    TAINTED = 2


@dataclass
class MapModel:
    """String-keyed map with per-key values (``map.get("keyA")`` precision)."""

    entries: dict[Any, Val] = field(default_factory=dict)
    imprecise: Val | None = None  # join of values stored under unknown keys

    def get(self, key: Any) -> Val:
        if key is not NO_CONST and key in self.entries and self.imprecise is None:
            return self.entries[key]
        return join_all([*self.entries.values(), *([self.imprecise] if self.imprecise else [])])

    def put(self, key: Any, value: Val) -> None:
        if key is NO_CONST:
            self.imprecise = value if self.imprecise is None else join(self.imprecise, value)
        else:
            self.entries[key] = value


@dataclass
class ListModel:
    """Ordered list with exact indices while every operation is constant."""

    items: list[Val] = field(default_factory=list)
    exact: bool = True

    def get(self, index: Any) -> Val:
        if self.exact and isinstance(index, int) and 0 <= index < len(self.items):
            return self.items[index]
        return join_all(self.items)

    def add(self, value: Val) -> None:
        self.items.append(value)

    def remove(self, index: Any) -> None:
        if self.exact and isinstance(index, int) and 0 <= index < len(self.items):
            self.items.pop(index)
        else:
            self.exact = False  # can't know what was removed: keep everything


@dataclass
class Val:
    taint: Taint = Taint.CLEAN
    const: Any = NO_CONST
    sanitized_for: frozenset[str] = frozenset()
    container: MapModel | ListModel | None = None
    kind: str | None = None  # e.g. "request", "local_object:<Class>"
    fields: dict[str, Val] | None = None  # field state of a local_object
    # An UNKNOWN part was merged in. A sanitizer proves only the tainted part
    # safe, so such a value can never be CLEAN for any family.
    has_unknown: bool = False

    def dangerous_for(self, family: str) -> Taint:
        """Taint as seen by a sink of ``family`` (sanitizers are per-family)."""
        base = self.taint
        if base == Taint.TAINTED and family in self.sanitized_for:
            base = Taint.UNKNOWN if self.has_unknown else Taint.CLEAN
        if self.container is not None:
            base = Taint(max(base, self.container.get(NO_CONST).dangerous_for(family)))
        return base

    def sanitize(self, families: frozenset[str]) -> Val:
        """This whole value passed through a sanitizer for ``families``.

        It covers unknown parts too, but only for its own families: anything
        sanitised before an unknown part was mixed in stays unproven.
        """
        kept = frozenset() if self.has_unknown else self.sanitized_for
        return Val(taint=self.taint, sanitized_for=kept | families)

    def without_structure(self, kind: str | None = None) -> Val:
        """Same taint and sanitizers, but no constant, container or fields."""
        return Val(
            taint=self.taint, sanitized_for=self.sanitized_for, kind=kind, has_unknown=self.has_unknown
        )

    def edited(self) -> Val:
        """Characters were removed, replaced or split off: that can undo the
        escaping, so a sanitizer applied earlier proves nothing any more."""
        flat = self.flat()
        return replace(flat, has_unknown=True) if flat.sanitized_for else flat

    def item(self, key: Any) -> Val:
        """One element of the container, plus whatever is uncertain about the container itself."""
        assert self.container is not None
        got = self.container.get(key)
        if self.taint == Taint.CLEAN:
            return got
        return join(
            got, Val(taint=self.taint, sanitized_for=self.sanitized_for, has_unknown=self.has_unknown)
        )

    def flat(self) -> Val:
        """Collapse container contents into the value's own taint."""
        if self.container is None:
            return self
        inner = self.container.get(NO_CONST)
        return combine([self.without_structure(), inner])


def _unknown_inside(*values: Val) -> bool:
    return any(v.has_unknown or v.taint == Taint.UNKNOWN for v in values)


CLEAN = Val()
UNKNOWN = Val(taint=Taint.UNKNOWN)
TAINTED = Val(taint=Taint.TAINTED)


def const(value: Any) -> Val:
    return Val(const=value)


def _opaque(value: Val) -> Val:
    """A join that forgets this was ``this`` or a project object must remember
    that its text is whatever its ``toString()`` returns."""
    kind = value.kind or ""
    if kind != "this" and not kind.startswith("local_object:"):
        return value
    return replace(value, taint=Taint(max(value.taint, Taint.UNKNOWN)))


def join(a: Val, b: Val) -> Val:
    if a is b:
        return a
    if a.kind != b.kind:
        a, b = _opaque(a), _opaque(b)
    taint = Taint(max(a.taint, b.taint))
    if a.taint == Taint.TAINTED and b.taint == Taint.TAINTED:
        sanitized = a.sanitized_for & b.sanitized_for
    else:
        sanitized = a.sanitized_for if a.taint == Taint.TAINTED else b.sanitized_for
    same_const = a.const is not NO_CONST and a.const == b.const
    container = a.container if a.container is b.container else None
    if container is None and (a.container or b.container):
        merged = MapModel()
        for c in (a.container, b.container):
            if c is not None:
                merged.put(NO_CONST, c.get(NO_CONST))
        container = merged
    return Val(
        taint=taint,
        const=a.const if same_const else NO_CONST,
        sanitized_for=sanitized,
        container=container,
        kind=a.kind if a.kind == b.kind else None,
        fields=_join_fields(a.fields, b.fields) if a.kind == b.kind else None,
        has_unknown=_unknown_inside(a, b),
    )


def _join_fields(a: dict[str, Val] | None, b: dict[str, Val] | None) -> dict[str, Val] | None:
    if a is None or b is None:
        return a if b is None else b
    return {k: join(a.get(k, UNKNOWN), b.get(k, UNKNOWN)) for k in a.keys() | b.keys()}


def join_all(values: list[Val]) -> Val:
    out = CLEAN
    for v in values:
        out = join(out, v)
    return out


def combine(values: list[Val]) -> Val:
    """Result of an operation over ``values`` (concat, generic call): the
    union of their taint, keeping only sanitizers every tainted input had."""
    # A request object handed to anything (wrapper ctor, helper, logger)
    # may leak attacker data through it -> the result is TAINTED.
    flat = [TAINTED if v.kind == "request" else v.flat() for v in values]
    taint = Taint(max([v.taint for v in flat] + [Taint.CLEAN]))
    tainted = [v.sanitized_for for v in flat if v.taint == Taint.TAINTED]
    sanitized = frozenset.intersection(*tainted) if tainted else frozenset()
    return Val(taint=taint, sanitized_for=sanitized, has_unknown=_unknown_inside(*flat))
