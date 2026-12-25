"""What a Python call returns: sanitizers, coercions, pass-throughs, unknowns."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import python_model as pm
from .python_names import BUILTINS, canonical
from .values import CLEAN, TAINTED, UNKNOWN, MapModel, Taint, Val, combine, join

_PURE_CALLS = frozenset(
    {
        "print",
        "isinstance",
        "issubclass",
        "callable",
        "type",
        "debug",
        "info",
        "warning",
        "error",
        "critical",
        "exception",
        "log",
    }
)


@dataclass
class Args:
    pos: list[Val] = field(default_factory=list)
    kw: dict[str, Val] = field(default_factory=dict)
    pos_nodes: list[Any] = field(default_factory=list)
    kw_nodes: dict[str, Any] = field(default_factory=dict)
    star: bool = False  # *args / **kwargs / generator argument: contents unknown

    def every(self) -> list[Val]:
        return [*self.pos, *self.kw.values(), *([UNKNOWN] if self.star else [])]

    def pick(self, index: int, *keywords: str) -> Val | None:
        if len(self.pos) > index:
            return self.pos[index]
        return next((self.kw[k] for k in keywords if k in self.kw), None)


class ResultMixin:
    """Requires: family, env, imports, _escape, _escape_inner."""

    family: str
    env: dict[str, Val]
    imports: dict[str, str]
    defined: frozenset[str] | set[str] = frozenset()  # module-level defs and assignments

    # ------------------------------------------------------------- results
    def real_name(self, names: list[str]) -> str:
        return canonical(names, self.imports, {*self.env, *self.defined})

    def _call_result(self, names: list[str], last: str, recv: Val | None, a: Args) -> Val:
        if a.star:
            return UNKNOWN
        if any(n in pm.TAINTED_CALLS for n in names):
            return TAINTED
        real = self.real_name(names)
        if real in pm.COERCIONS:
            return CLEAN
        if recv is not None and last in pm.SAFE_RESULT_METHODS:
            # ``find``/``isdigit`` on an object we know nothing about could be anything.
            return UNKNOWN if recv.taint == Taint.UNKNOWN else CLEAN
        trusted = self._sanitized(real, a)
        if trusted is not None:
            return trusted
        module_fn = real in pm.PASSTHROUGH and ("." in real or real in BUILTINS)
        if module_fn or (recv is not None and last in pm.PASSTHROUGH):
            return self._passthrough(recv if not module_fn else None, last, a)
        if recv is not None and recv.taint == Taint.TAINTED and last not in pm.MUTATORS:
            return TAINTED
        # Only a list or dict of ours is known to keep its arguments to itself.
        held = recv is not None and recv.container is not None and last in pm.MUTATORS
        if not held and last not in _PURE_CALLS:
            self._escape(a.every())
        return CLEAN if held else UNKNOWN

    def _sanitized(self, real: str, a: Args) -> Val | None:
        if real in pm.PARTIAL_SANITIZERS.get(self.family, ()):
            # ``basename("..")`` is "..": narrower, but not proven harmless.
            out = combine(a.every())
            return out if out.taint == Taint.CLEAN else UNKNOWN
        families = frozenset(f for f, s in pm.SANITIZERS.items() if real in s)
        if not families:
            return None
        out = combine(a.every()).sanitize(families)
        # options can weaken an HTML escaper (``quote=False``, ``tags=``)
        return out.edited() if a.kw and "xss" in families else out

    def _passthrough(self, recv: Val | None, last: str, a: Args) -> Val:
        model = recv.container if recv is not None else None
        # ``d.get('k')`` or ``next(iter(g))`` may hand back a list held inside.
        self._escape_inner([v for v in [recv, *a.every()] if v is not None])
        if last == "get" and isinstance(model, MapModel) and a.pos:
            found = recv.item(a.pos[0].const)
            return join(found, a.pos[1]) if len(a.pos) > 1 else join(found, Val(const=None))
        out = combine([*([recv] if recv is not None else []), *a.every()])
        return out if last in pm.PRESERVING else out.edited()
