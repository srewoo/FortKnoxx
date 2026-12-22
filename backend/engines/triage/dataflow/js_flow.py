"""Find the sinks on the finding's line(s) and evaluate their inputs."""

from __future__ import annotations

from typing import Any

from . import js_sinks as sk
from .js_binding import BindingMixin, Budget
from .js_call import CallMixin
from .js_expr import ExprMixin
from .js_helpers import HelperMixin
from .js_index import FileIndex
from .js_inputs import InputsMixin
from .js_project import JsProject
from .js_values import truth
from .values import Val


class JsFlow(InputsMixin, HelperMixin, CallMixin, ExprMixin, BindingMixin):
    """One evaluator per file (and per helper invocation)."""

    def __init__(
        self,
        index: FileIndex,
        family: str,
        *,
        project: JsProject | None = None,
        path: str | None = None,
        budget: Budget | None = None,
        depth: int = 0,
    ) -> None:
        self.index = index
        self.family = family
        self.project = project
        self.path = path
        self.budget = budget or Budget()
        self.depth = depth
        self.overrides: dict[int, dict[int, Val]] = {}
        self.stack: frozenset = frozenset()
        self.memo: dict[int, Val] = {}
        self.active: set[int] = set()
        self.cycles = 0

    def child(self, index: FileIndex, path: str | None) -> JsFlow:
        flow = JsFlow(
            index,
            self.family,
            project=self.project,
            path=path,
            budget=self.budget,
            depth=self.depth + 1,
        )
        flow.stack = self.stack
        return flow

    def dead(self, node: Any) -> bool:
        """Is ``node`` inside a branch whose condition is constantly false?"""
        cur = node
        while cur.parent is not None:
            parent = cur.parent
            if parent.type in {"if_statement", "ternary_expression"}:
                known = truth(self.eval(parent.child_by_field_name("condition")))
                skipped = "consequence" if known is False else "alternative"
                if known is not None and parent.child_by_field_name(skipped) == cur:
                    return True
            loop = parent.type == "while_statement" and parent.child_by_field_name("body") == cur
            if loop and truth(self.eval(parent.child_by_field_name("condition"))) is False:
                return True
            cur = parent
        return False

    def is_sink_call(self, node: Any) -> bool:
        return self.sink_mode(node) is not None

    def sink_mode(self, node: Any) -> str | None:
        fn = node.child_by_field_name("constructor" if node.type == "new_expression" else "function")
        if fn is None:
            return None
        name = self.callee_name(fn)
        receiver = ""
        if fn.type == "member_expression":
            last = self.text(fn.child_by_field_name("property"))
            receiver = self.text(fn.child_by_field_name("object"))
        else:
            last = name.split(".")[-1] if name else self.text(fn)
        mode = sk.classify(self.family, last, receiver, name)
        if mode == "command" and self._regex_receiver(fn):
            return None
        return mode

    def _regex_receiver(self, fn: Any) -> bool:
        if fn.type != "member_expression":
            return False
        obj = fn.child_by_field_name("object")
        if obj.type == "identifier":
            binding = self.index.resolve(self.text(obj), obj)
            if binding is None or len(binding.defs) != 1 or binding.defs[0].node is None:
                return False
            obj = binding.defs[0].node
        return obj.type == "regex" or self.text(obj).startswith("new RegExp(")
