"""Value algebra for the JS/TS verifier, layered on the shared ``Val``.

Differences from ``values.combine``/``values.join`` that matter for soundness:
merging an UNKNOWN value with a *sanitized* tainted value must stay UNKNOWN
(the shared helpers would keep the sanitizer and read as clean).

``kind`` is one of ``None`` (primitive), ``"request"``, ``"container"`` (a
mutable object/array, so aliasing and mutation matter) or ``"function"``.
"""

from __future__ import annotations

from .values import CLEAN, NO_CONST, UNKNOWN, Taint, Val

FUNCTION = Val(taint=Taint.UNKNOWN, kind="function")
REQUEST = Val(taint=Taint.TAINTED, kind="request")


def raw_tainted(val: Val) -> bool:
    """Attacker data that no sanitizer of any family has touched."""
    return val.taint == Taint.TAINTED and not val.sanitized_for


def mix(values: list[Val]) -> Val:
    """Union of ``values`` as one primitive-or-unknown value."""
    if any(v.kind == "request" or raw_tainted(v) for v in values):
        return Val(taint=Taint.TAINTED)
    if any(v.taint == Taint.UNKNOWN for v in values):
        return UNKNOWN
    tainted = [v.sanitized_for for v in values if v.taint == Taint.TAINTED]
    if not tainted:
        return CLEAN
    return Val(taint=Taint.TAINTED, sanitized_for=frozenset.intersection(*tainted))


def container(fields: dict[str, Val], extra: list[Val] | None = None) -> Val:
    """An object/array literal: per-key values plus the union of everything."""
    parts = [*fields.values(), *(extra or [])]
    merged = mix(parts)
    out = Val(taint=merged.taint, sanitized_for=merged.sanitized_for, kind="container", fields=fields)
    if extra:
        out.fields = None if any(p.kind for p in parts) else {"*": flat(merged)}
    return out


def as_container(val: Val) -> Val:
    return Val(taint=val.taint, sanitized_for=val.sanitized_for, kind="container", fields=val.fields)


def rebuilt(val: Val, parts: list[Val]) -> Val:
    """A container assembled from several definitions/writes: shallow ones are
    marked so reading a member cannot hand out a mutable reference."""
    shallow = all(p.kind is None or (p.fields is not None and not nested(p)) for p in parts)
    fields = {"*": flat(val)} if shallow else None
    return Val(taint=val.taint, sanitized_for=val.sanitized_for, kind="container", fields=fields)


def flat(val: Val) -> Val:
    """Drop structure and constness, keep taint."""
    return Val(taint=val.taint, sanitized_for=val.sanitized_for)


def transformed(values: list[Val]) -> Val:
    """Result of a transforming operation (decode, slice...): a sanitizer
    applied earlier can no longer be trusted."""
    out = mix(values)
    if out.sanitized_for or any(v.sanitized_for for v in values):
        return UNKNOWN
    return out


def nested(val: Val) -> bool:
    """Whether reading a member of ``val`` could hand out a mutable reference."""
    if val.fields is None:
        return True
    return any(f.kind is not None for f in val.fields.values())


def truth(val: Val) -> bool | None:
    """JavaScript truthiness when ``val`` is a known constant, else ``None``."""
    return None if val.const is NO_CONST else bool(val.const)
