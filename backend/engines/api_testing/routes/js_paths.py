"""Path-argument parsing for JS/TS route registrations."""

from __future__ import annotations

import itertools
import re

from .textscan import split_top_level, string_value

_PLACEHOLDER = re.compile(r"\$\{\s*([\w$.]+)\s*\}")
_FOR_OF = re.compile(r"for\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+(\w+)\s*\)")
_FOREACH = re.compile(r"(\w+)\.forEach\(\s*\(?\s*(\w+)")
_ARRAY = re.compile(r"(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*\[([^\]]*)\]")
_CONST = re.compile(r"(?:const|let|var)\s+(\w+)\s*(?::\s*string\s*)?=\s*(['\"])([^'\"\n]*)\2\s*[;\n]")


class JsScope:
    """File-level literal arrays and string constants used to resolve paths."""

    def __init__(self, text: str) -> None:
        arrays = {m.group(1): _strings(m.group(2)) for m in _ARRAY.finditer(text)}
        self.consts = {m.group(1): m.group(3) for m in _CONST.finditer(text)}
        self.loops: dict[str, list[str]] = {}
        for m in _FOR_OF.finditer(text):
            if m.group(2) in arrays:
                self.loops[m.group(1)] = arrays[m.group(2)]
        for m in _FOREACH.finditer(text):
            if m.group(1) in arrays:
                self.loops[m.group(2)] = arrays[m.group(1)]


def _strings(body: str) -> list[str]:
    return [v for v in (string_value(p) for p in split_top_level(body, ",")) if v is not None]


def _expand_template(body: str, scope: JsScope) -> list[str]:
    names = [m.group(1) for m in _PLACEHOLDER.finditer(body)]
    choices = [scope.loops.get(n) or [scope.consts.get(n) or "{" + n.split(".")[-1] + "}"] for n in names]
    out = []
    for combo in itertools.product(*choices):
        it = iter(combo)
        out.append(_PLACEHOLDER.sub(lambda _m, it=it: next(it), body))
    return out


def _literal_paths(expr: str, scope: JsScope) -> list[str] | None:
    value = string_value(expr)
    if value is not None:
        return _expand_template(value, scope) if expr[0] == "`" else [value]
    if re.fullmatch(r"[\w$]+", expr) and expr in scope.consts:
        return [scope.consts[expr]]
    return None


def path_values(expr: str, scope: JsScope) -> list[str] | None:
    """Resolve a path argument to concrete path strings, or ``None``."""
    expr = expr.strip()
    if expr.startswith("[") and expr.endswith("]"):
        out: list[str] = []
        for item in split_top_level(expr[1:-1], ","):
            out.extend(path_values(item, scope) or [])
        return out or None
    parts = split_top_level(expr, "+")
    if len(parts) > 1:
        pieces = [_literal_paths(p, scope) for p in parts]
        if any(p is None for p in pieces):
            return None
        return ["".join(c) for c in itertools.product(*pieces)]  # type: ignore[arg-type]
    return _literal_paths(expr, scope)
