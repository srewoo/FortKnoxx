"""Lexical scopes, and the pre-scan that finds variables changed behind our back."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import Any

from .go_nodes import expressions, field, named, root_name, text, walk
from .go_values import UNKNOWN, Val, join


class Env:
    def __init__(self, base: dict[str, Val] | None = None) -> None:
        self.scopes: list[dict[str, Val]] = [dict(base or {})]

    def push(self) -> None:
        self.scopes.append({})

    def pop(self) -> None:
        self.scopes.pop()

    def lookup(self, name: str) -> Val | None:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def names(self) -> set[str]:
        return set().union(*(s.keys() for s in self.scopes))

    def declare(self, name: str, val: Val) -> None:
        if name != "_":
            self.scopes[-1][name] = val

    def declared_here(self, name: str) -> bool:
        return name in self.scopes[-1]

    def set(self, name: str, val: Val) -> None:
        for scope in reversed(self.scopes):
            if name in scope:
                scope[name] = val
                return

    def fork(self) -> Env:
        return copy.deepcopy(self)


def merge(envs: list[Env], depth: int) -> Env:
    """Join the outermost ``depth`` scopes of several paths."""
    out = Env()
    out.scopes = []
    for level in range(depth):
        names = set().union(*(e.scopes[level].keys() for e in envs))
        scope: dict[str, Val] = {}
        for name in names:
            vals = [e.scopes[level].get(name, UNKNOWN) for e in envs]
            merged = vals[0]
            for val in vals[1:]:
                merged = join(merged, val)
            scope[name] = merged
        out.scopes.append(scope)
    return out


_LEFT_HOLDERS = frozenset(
    {"assignment_statement", "short_var_declaration", "range_clause", "receive_statement"}
)


def written_names(node: Any) -> set[str]:
    """Superset of the names a subtree may rebind or mutate."""
    out: set[str] = set()
    for cur in walk(node):
        targets: list[Any] = []
        if cur.type in _LEFT_HOLDERS:
            targets = expressions(field(cur, "left"))
        elif cur.type in {"inc_statement", "dec_statement", "send_statement"}:
            targets = named(cur)[:1]
        elif cur.type == "unary_expression" and cur.children[0].type == "&":
            targets = [field(cur, "operand")]
        elif cur.type == "call_expression":
            fn = field(cur, "function")
            if fn is not None and fn.type == "selector_expression":
                targets = [field(fn, "operand")]
            elif fn is not None and text(fn) in {"copy", "delete"}:
                targets = named(field(cur, "arguments"))[:1]
        out.update(n for t in targets if (n := root_name(t)))
    return out


@dataclass
class Hazards:
    pinned: set[str] = dc_field(default_factory=set)  # never provably clean
    mutable: set[str] = dc_field(default_factory=set)  # changes after declaration
    fatal: str | None = None  # function cannot be modelled at all
    field_writes: set[str] = dc_field(default_factory=set)
    calls: set[str] = dc_field(default_factory=set)  # method/function last names


def _is_fprint_target(node: Any) -> bool:
    """``fmt.Fprintf(&sb, ...)`` is modelled, so it does not pin ``sb``."""
    args = node.parent
    call = args.parent if args is not None and args.type == "argument_list" else None
    fn = field(call, "function") if call is not None and call.type == "call_expression" else None
    return fn is not None and text(fn).startswith("fmt.Fprint") and named(args)[0] == node


# A closure returning only these hands back a copy, never the variable itself.
_COPIED_RESULTS = frozenset(
    "string bool byte rune error int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 "
    "float32 float64".split()
)


def _shared_results(closure: Any) -> set[str]:
    """Outer slices, maps and pointers a closure hands to whoever calls it."""
    result = field(closure, "result")
    if result is None or set(text(result).strip("()").replace(",", " ").split()) <= _COPIED_RESULTS:
        return set()
    returns = (n for n in walk(field(closure, "body")) if n.type == "return_statement")
    values = [value for ret in returns for listed in named(ret) for value in expressions(listed)]
    given = {name for value in values if value.type != "call_expression" and (name := root_name(value))}
    return _through_locals(field(closure, "body"), given)


def _through_locals(body: Any, given: set[str]) -> set[str]:
    """``given`` plus what a local among them was bound to (``q := parts; return q``)."""
    kinds = {"short_var_declaration": ("left", "right"), "assignment_statement": ("left", "right")}
    kinds["var_spec"] = ("name", "value")
    binds = [
        (target, value)
        for n in walk(body)
        if n.type in kinds
        for target, value in zip(
            expressions(field(n, kinds[n.type][0])), expressions(field(n, kinds[n.type][1])), strict=False
        )
    ]
    while True:
        more = {
            name
            for target, value in binds
            if text(target) in given and value.type != "call_expression" and (name := root_name(value))
        }
        if more <= given:
            return given
        given = given | more


def _scan_node(node: Any, out: Hazards) -> None:
    kind = node.type
    if kind in {"goto_statement", "labeled_statement"}:
        out.fatal = "goto/labels are not modelled"
    elif kind == "call_expression":
        fn = field(node, "function")
        last = text(fn).split(".")[-1]
        out.calls.add(last)
        if text(fn) == "recover":
            out.fatal = "recover() is not modelled"
    elif kind == "unary_expression" and node.children[0].type == "&":
        name = root_name(field(node, "operand"))
        if name and not _is_fprint_target(node):
            out.pinned.add(name)
    elif kind == "func_literal":
        out.pinned.update(written_names(field(node, "body")))
        out.pinned.update(_shared_results(node))
    elif kind in {"qualified_type", "selector_expression"} and text(node).startswith(("reflect.", "unsafe.")):
        out.fatal = "reflection/unsafe is not modelled"


def hazards(fn: Any) -> Hazards:
    out = Hazards()
    for node in walk(fn):
        _scan_node(node, out)
        if node.type in {"range_clause", "receive_statement", "call_expression", "unary_expression"}:
            out.mutable.update(written_names(node))
        elif node.type in {"assignment_statement", "inc_statement", "dec_statement"}:
            left = field(node, "left")
            for target in expressions(left) if left is not None else named(node)[:1]:
                if name := root_name(target):
                    out.mutable.add(name)
                out.field_writes.update(
                    text(field(n, "field")) for n in walk(target) if n.type == "selector_expression"
                )
    out.mutable |= out.pinned
    return out
