"""Call results: coercions, sanitizers, pass-throughs and project helpers."""

from __future__ import annotations

from typing import Any

from . import js_model as jm
from .js_index import FileIndex
from .js_scope import unwrap
from .js_values import as_container, flat, mix, raw_tainted, transformed
from .values import CLEAN, TAINTED, UNKNOWN, Val


class CallMixin:
    index: FileIndex

    def callee_name(self, fn: Any) -> str:
        """Dotted callee, import/require resolved; ``""`` when it is a local value."""
        fn = unwrap(fn)
        if fn is None:
            return ""
        if fn.type == "member_expression":
            base = self.callee_name(fn.child_by_field_name("object"))
            prop = self.text(fn.child_by_field_name("property"))
            return f"{base}.{prop}" if base else ""
        if fn.type != "identifier":
            return ""
        name = self.text(fn)
        binding = self.index.resolve(name, fn)
        if binding is None:
            return name
        if binding.origin is None or binding.writes:
            return ""
        module, export = binding.origin
        if module.startswith("."):
            return ""
        module = module.removeprefix("node:").replace("fs/promises", "fs")
        return module if export in (None, "default") else f"{module}.{export}"

    def _from_import(self, fn: Any) -> bool:
        """The callee starts at an ``import`` / ``require``, not at a global anyone may define."""
        head = unwrap(fn)
        while head is not None and head.type == "member_expression":
            head = unwrap(head.child_by_field_name("object"))
        if head is None or head.type != "identifier":
            return False
        binding = self.index.resolve(self.text(head), head)
        return binding is not None and binding.origin is not None

    def arguments(self, node: Any) -> list[Any]:
        args = node.child_by_field_name("arguments")
        if args is None:
            return []
        if args.type == "template_string":
            return [args]
        return [a for a in args.named_children if a.type != "comment"]

    def pure_consumer(self, call: Any, deep: bool) -> bool:
        """Does ``call`` only read its argument? (Used by the escape analysis.)
        ``deep``: the argument holds objects a returned view could expose."""
        if call.type != "call_expression":
            return False
        name = self.callee_name(call.child_by_field_name("function"))
        if deep and name.startswith("Object."):
            return False
        if name in jm.PURE_CALLS or name.startswith(jm.PURE_PREFIXES):
            return True
        return self.is_sink_call(call) and name.split(".")[-1] not in {"update", "remove", "run", "all"}

    def _e_call_expression(self, node: Any) -> Val:
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if args is not None and args.type == "template_string":
            return UNKNOWN  # tagged template: the tag may do anything
        name = self.callee_name(fn)
        nodes = self.arguments(node)
        if name in jm.COERCIONS or name.startswith(jm.COERCION_PREFIXES):
            return CLEAN
        values = [self.eval(a) for a in nodes]
        if name in jm.PARTIAL_SANITIZERS:
            return CLEAN if mix(values).taint == CLEAN.taint else UNKNOWN
        families = frozenset(f for f, names in jm.SANITIZERS.items() if name in names)
        if families and (name in jm.LANGUAGE_SANITIZERS or self._from_import(fn)):
            return self._sanitized(values, families)
        spread = any(a.type == "spread_element" for a in nodes)
        if name in jm.PASSTHROUGH_CALLS and not spread:
            out = mix(values) if name in jm.PRESERVING else transformed(values)
            return as_container(out) if name.startswith(("Object.", "Array.", "JSON.parse")) else out
        if name == "require" or spread:
            return UNKNOWN
        helper = self.helper_result(fn, values)
        if helper is not None:
            return helper
        return self._method_result(fn, values, nodes)

    def _sanitized(self, values: list[Val], families: frozenset[str]) -> Val:
        if len(values) != 1:
            return UNKNOWN  # options may widen what is allowed
        val = values[0]
        if val.taint != TAINTED.taint and val.kind != "request":
            return flat(val)
        return Val(taint=TAINTED.taint, sanitized_for=val.sanitized_for | families)

    def _method_result(self, fn: Any, values: list[Val], nodes: list[Any]) -> Val:
        fn = unwrap(fn)
        if fn.type != "member_expression":
            return UNKNOWN
        method = self.text(fn.child_by_field_name("property"))
        recv = self.eval(fn.child_by_field_name("object"))
        if recv.kind == "request":
            return TAINTED if method in jm.REQUEST_SOURCE_METHODS else UNKNOWN
        if any(v.kind == "function" for v in values) or recv.kind == "function":
            return UNKNOWN
        if method in jm.BOOL_OR_INT_METHODS:
            unmodelled = recv.taint == UNKNOWN.taint and recv.kind != "container"
            return UNKNOWN if unmodelled else CLEAN  # may be a query on a store
        if method in jm.PASSTHROUGH_METHODS:
            if method in {"get", "getAll"} and (recv.kind == "container" or not raw_tainted(recv)):
                return UNKNOWN  # an unmodelled getter is not a source of truth
            parts = [recv, *values]
            return mix(parts) if method in jm.PRESERVING_METHODS else transformed(parts)
        if method == "replace" or method == "replaceAll":
            out = mix([recv, *values])
            return UNKNOWN if out.taint != CLEAN.taint else CLEAN
        return UNKNOWN

    def _e_new_expression(self, node: Any) -> Val:
        fn = node.child_by_field_name("constructor")
        name = self.callee_name(fn)
        values = [self.eval(a) for a in self.arguments(node)]
        if name == "Date":
            return CLEAN
        if name in jm.PASSTHROUGH_NEW:
            out = mix(values) if name in jm.PRESERVING else transformed(values)
            return as_container(out) if name != "String" else out
        return UNKNOWN
