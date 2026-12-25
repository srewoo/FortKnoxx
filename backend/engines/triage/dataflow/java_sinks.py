"""Which values the Java engine judges on the finding's line."""

from __future__ import annotations

from typing import Any

from . import java_jdk as jdk
from . import java_model as m
from .escaping_context import leans_on_sanitizer
from .java_fields import as_text
from .values import Taint, Val

_CALL_NODES = {"method_invocation", "object_creation_expression"}
# The query is the argument: a handle of unknown origin says nothing about it.
_QUERY_ARGUMENT = {
    "injection.sql": frozenset(
        "executeQuery executeUpdate executeLargeUpdate execute addBatch prepareStatement prepareCall".split()
    ),
    "injection.ldap": frozenset({m.LDAP_SEARCH[0]}),
}


class SinkMixin:
    """Requires: trusted_types, text, eval, env, family, sink_taints, uncertain, escaped_sink, vacuous, _args."""

    env: dict[str, Val]
    family: str

    def _was_configured(self, call: Any, obj: Any) -> bool:
        """Did this method hand the connection anything else before searching?"""
        top = call
        while top.parent is not None and top.type not in {"method_declaration", "constructor_declaration"}:
            top = top.parent
        stack = [top]
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type == "method_invocation" and self.text(n.child_by_field_name("object")) == self.text(obj):
                has_args = bool(n.child_by_field_name("arguments").named_children)
                if has_args and self.text(n.child_by_field_name("name")) != "search":
                    return True
        return False

    def _record_sink(self, stmt: Any) -> None:
        calls = self._calls_in(stmt)
        if not calls:
            self.uncertain = True
            return
        judged = False
        for call in calls:
            inputs = self._sink_inputs(call)
            if not inputs:
                continue
            judged = True
            self.sink_taints.append(max(v.dangerous_for(self.family) for v in inputs))
            self.escaped_sink = self.escaped_sink or any(leans_on_sanitizer(v, self.family) for v in inputs)
        # A statement that hands a sink nothing proves nothing about it.
        self.vacuous = self.vacuous or not judged

    def _calls_in(self, stmt: Any) -> list[Any]:
        calls = []
        stack = [stmt]
        while stack:
            n = stack.pop()
            # Every call in the innermost statement: scanners report the
            # statement's first line while the sink call may start below it.
            if n.type in _CALL_NODES:
                calls.append(n)
            stack.extend(n.named_children)
        return calls

    def _sink_inputs(self, call: Any) -> list[Val]:
        inputs = [as_text(v) for v in self._args(call)]
        obj = call.child_by_field_name("object")
        if obj is None:
            return inputs
        if obj.type == "identifier" and self.text(obj) in self.env:
            receiver = self.env[self.text(obj)]
            name = self.text(call.child_by_field_name("name")) if call.type == "method_invocation" else ""
            handle = name in _QUERY_ARGUMENT.get(self.family, ()) and bool(inputs)
            if handle and self.family != m.LDAP_SEARCH[1]:
                # Only a declared database handle runs its argument, whatever its origin.
                handle = self.trusted_types(obj, jdk.SQL_HANDLES)
            tainted = receiver.dangerous_for(self.family) == Taint.TAINTED
            configured = self.family == m.LDAP_SEARCH[1] and handle and self._was_configured(call, obj)
            if not handle or tainted or configured:
                inputs.append(receiver)
        elif not inputs and not self._names_a_class(obj):
            inputs.append(self.eval(obj))  # the receiver is all the sink is given
        return inputs

    def _names_a_class(self, obj: Any) -> bool:
        if obj.type not in {"identifier", "field_access", "scoped_identifier"}:
            return False
        head, last = self.text(obj).split(".")[0], self.text(obj).split(".")[-1]
        return head != "this" and head not in self.field_names and last[:1].isupper()


__all__ = ["SinkMixin"]
