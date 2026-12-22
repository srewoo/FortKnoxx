"""Constant folding of ``String`` methods for the Java dataflow verifier."""

from __future__ import annotations

from . import java_model as m
from .values import NO_CONST, Val, const


def fold_string(recv: Val, name: str, args: list[Val]) -> Val | None:
    if name not in m.FOLDABLE_STRING_METHODS or recv.const is NO_CONST:
        return None
    if any(a.const is NO_CONST for a in args):
        return None
    vals = [a.const for a in args]
    s = recv.const
    try:
        if name == "charAt":
            return const(str(s)[vals[0]])
        if name == "substring":
            return const(str(s)[vals[0] : vals[1]] if len(vals) > 1 else str(s)[vals[0] :])
        if name in {"toUpperCase", "toLowerCase", "trim", "toString"}:
            return const(
                {"toUpperCase": str.upper, "toLowerCase": str.lower, "trim": str.strip}.get(name, str)(str(s))
            )
        if name == "length":
            return const(len(str(s)))
        if name == "equals":
            return const(s == vals[0])
        if name == "concat":
            return const(f"{s}{vals[0]}")
    except (IndexError, TypeError):
        return None
    return None
