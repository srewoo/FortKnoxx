"""Environment helpers shared by the Python statement interpreters."""

from __future__ import annotations

from typing import Any

from .values import UNKNOWN, Val, join

Env = dict[str, Val]


def join_envs(a: Env, b: Env) -> Env:
    return {k: join(a.get(k, UNKNOWN), b.get(k, UNKNOWN)) for k in a.keys() | b.keys()}


def widen(env: Env, names: set[str]) -> Env:
    return {**env, **{n: join(env.get(n, UNKNOWN), UNKNOWN) for n in names}}


def assigned_names(node: Any, text: Any) -> set[str]:
    """Superset of the variable names a subtree may (re)bind or mutate."""
    out: set[str] = set()

    def idents(n: Any) -> None:
        stack = [n]
        while stack:
            cur = stack.pop()
            if cur.type == "identifier":
                out.add(text(cur))
            stack.extend(cur.named_children)

    stack = [node]
    while stack:
        cur = stack.pop()
        stack.extend(cur.named_children)
        if cur.type in {"assignment", "augmented_assignment", "for_statement"}:
            idents(cur.child_by_field_name("left"))
        elif cur.type == "named_expression":
            out.add(text(cur.child_by_field_name("name")))
        elif cur.type in {
            "as_pattern_target",
            "global_statement",
            "nonlocal_statement",
            "delete_statement",
            "dotted_name",
            "aliased_import",
        }:
            idents(cur)
        elif cur.type == "call":
            fn = cur.child_by_field_name("function")
            if fn is not None and fn.type == "attribute":
                idents(fn.child_by_field_name("object"))
    return out
