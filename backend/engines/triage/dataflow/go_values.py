"""Abstract values for the Go dataflow verifier.

``Cell`` models the shared backing store of reference values (slices, maps,
pointers, structs). Aliases share a cell through union-find and a cell's
taint only ever rises, so a write through any alias is seen by all of them.
Cells are deliberately not copied at branches (over-approximation).

The finding's family is fixed for one run, so sanitizers are applied when the
call is evaluated; ``raw`` remembers the taint underneath, for decoders and
for positions where the sanitizer does not hold.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from .values import NO_CONST, Taint


class Cell:
    __slots__ = ("parent", "taint")

    def __init__(self, taint: Taint = Taint.CLEAN) -> None:
        self.parent: Cell | None = None
        self.taint = taint

    def find(self) -> Cell:
        root = self
        while root.parent is not None:
            root = root.parent
        if root is not self:
            self.parent = root
        return root

    def add(self, taint: Taint) -> None:
        root = self.find()
        root.taint = Taint(max(root.taint, taint))

    def union(self, other: Cell) -> Cell:
        a, b = self.find(), other.find()
        if a is not b:
            a.add(b.taint)
            b.parent = a
        return a

    def __deepcopy__(self, memo: dict) -> Cell:
        return self


@dataclass(frozen=True)
class Val:
    taint: Taint = Taint.CLEAN
    const: Any = NO_CONST
    kind: str | None = None  # request | writer | client | stmt | builder
    cell: Cell | None = None  # None: immutable value (string, number, bool)
    raw: Taint = Taint.CLEAN  # taint underneath a sanitizer
    base_only: bool = False  # clean only as the final path component
    escaped: bool = False  # query-escaped: safe after a constant URL prefix
    elems: tuple[Val, ...] | None = None  # multiple return values

    def level(self) -> Taint:
        held = self.cell.find().taint if self.cell is not None else Taint.CLEAN
        return Taint(max(self.taint, held))

    def underlying(self) -> Taint:
        return Taint(max(self.level(), self.raw))

    def stored(self) -> Taint:
        """Taint once written into a container, where position is lost."""
        return self.underlying() if self.base_only else self.level()

    def desanitized(self) -> Val:
        return Val(taint=self.underlying(), cell=Cell())


CLEAN = Val()
UNKNOWN = Val(taint=Taint.UNKNOWN)
TAINTED = Val(taint=Taint.TAINTED)


def const(value: Any) -> Val:
    return Val(const=value)


def fresh(taint: Taint = Taint.CLEAN, **extra: Any) -> Val:
    """A value that may be reference-typed: give it its own cell."""
    return Val(taint=taint, cell=Cell(), **extra)


def doubtful(raw: Taint) -> Val:
    """Sanitized, but in a context where that may not hold: never clean, never proven."""
    return Val(taint=Taint(min(raw, Taint.UNKNOWN)), raw=raw)


def mix(values: list[Val]) -> Val:
    """Result of building one value out of others (concat, format, convert)."""
    taint = max([v.stored() for v in values] + [Taint.CLEAN])
    raw = max([v.underlying() for v in values] + [Taint.CLEAN])
    dirty = [v for v in values if v.stored() != Taint.CLEAN]
    escaped = any(v.escaped for v in values) and all(v.escaped for v in dirty)
    return Val(taint=Taint(taint), raw=Taint(raw), escaped=escaped)


def join(a: Val, b: Val) -> Val:
    """Merge of two control-flow paths."""
    if a is b:
        return a
    cell = a.cell.union(b.cell) if a.cell is not None and b.cell is not None else a.cell or b.cell
    same = a.const is not NO_CONST and type(a.const) is type(b.const) and a.const == b.const
    kind = a.kind if a.kind == b.kind else None
    if "request" in (a.kind, b.kind):
        kind = "request"
    return Val(
        taint=Taint(max(a.taint, b.taint)),
        const=a.const if same else NO_CONST,
        kind=kind,
        cell=cell,
        raw=Taint(max(a.raw, b.raw)),
        base_only=a.base_only or b.base_only,
        escaped=a.escaped and b.escaped,
    )


def widened(v: Val) -> Val:
    """Forget everything a loop may have changed."""
    if v.cell is not None:
        v.cell.add(Taint.UNKNOWN)
    if v.kind == "request":
        return v
    return replace(join(v, UNKNOWN), kind=v.kind)
