"""Call dispatch and sink recording; what calls return is in ``go_results``."""

from __future__ import annotations

import re
from typing import Any

from . import go_model as gm
from .go_nodes import field, named, text
from .go_values import Cell, Val
from .values import Taint

_STATEMENT_METHODS = frozenset({"Prepare", "PrepareContext"})
_PLACEHOLDER = re.compile(r"\?|\$\d")


class CallMixin:
    family: str

    def _e_call_expression(self, node: Any) -> Val:
        self.visited.add(node.id)
        fn = field(node, "function")
        while fn.type == "parenthesized_expression" and named(fn):
            fn = named(fn)[0]
        arg_nodes = named(field(node, "arguments"))
        qualified = self.qualified(fn) if fn.type == "selector_expression" else None
        recv, method = None, ""
        if fn.type == "selector_expression" and qualified is None:
            recv, method = self.eval(field(fn, "operand")), text(field(fn, "field"))
        elif fn.type != "selector_expression" and fn.type != "identifier":
            self.eval(fn)
        args = [self.eval(a) for a in arg_nodes]
        sink = self._record_sink(node, qualified, recv, method, args)
        if fn.type == "identifier" and qualified is None:
            result = self._local_or_builtin(node, text(fn), arg_nodes, args)
        elif qualified is not None:
            result = self._package_call(node, qualified, arg_nodes, args)
        elif recv is not None:
            result = self._method_call(fn, recv, method, arg_nodes, args)
        else:
            result = self._opaque(arg_nodes, args)
        if not sink and node.id not in self.resolved:
            self._note_unmodelled(node, qualified, method, args)
        return self._prepared(method, args) or result

    def _prepared(self, method: str, args: list[Val]) -> Val | None:
        """``Prepare`` of SQL with placeholders: later arguments are bound values."""
        position = 0 if method == "Prepare" else 1
        if self.family != "injection.sql" or method not in _STATEMENT_METHODS or len(args) <= position:
            return None
        text_value = args[position].const
        if isinstance(text_value, str) and _PLACEHOLDER.search(text_value):
            return Val(kind="stmt", cell=Cell())
        return None

    # ------------------------------------------------------------- sinks
    def _record_sink(
        self, node: Any, qualified: str | None, recv: Val | None, method: str, args: list[Val]
    ) -> bool:
        if not self.in_target(node):
            return False
        chosen = self.sink_inputs(qualified, recv, method, args)
        if chosen is None:
            return False
        worst = max((v.level() for v in chosen), default=Taint.CLEAN)
        self.sink_taints.append(Taint(worst))
        return True

    def _note_unmodelled(self, node: Any, qualified: str | None, method: str, args: list[Val]) -> None:
        """A call we do not know, fed non-clean data on the flagged line."""
        if not self.starts_in_target(node) or all(a.level() == Taint.CLEAN for a in args):
            return
        if qualified is not None:
            package = qualified.rsplit(".", 1)[0]
            known = (
                qualified in gm.PURE_FUNCS | gm.PASSTHROUGH_FUNCS | gm.COERCIONS | gm.SOURCE_FUNCS
                or package in gm.PASSTHROUGH_PACKAGES | gm.PURE_PACKAGES
                or any(qualified in s for s in gm.SANITIZERS.values())
            )
        else:
            fn = text(field(node, "function"))
            known = method in gm.PURE_METHODS or fn in gm.BUILTINS | gm.NUMERIC_TYPES | {"string"}
        if not known:
            self.uncertain = True
