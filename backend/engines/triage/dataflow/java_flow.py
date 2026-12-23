"""Statement walker + verdict for the Java dataflow verifier.

Given (source, finding line, CWE family) it answers: can attacker data
reach the sink on that line? It walks every method in the file as an entry
point, follows same-file helper calls (depth-limited), folds constant
conditions / switches so dead branches are skipped, and records the taint of
every sink argument it meets on the finding line.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from typing import Any

from . import java_model as m
from .escaping_context import leans_on_sanitizer
from .java_expr import ExprMixin
from .java_fields import FieldMixin
from .java_stmt import StmtMixin
from .values import CLEAN, NO_CONST, UNKNOWN, Taint, Val, join

_MAX_DEPTH = 6
_CALL_NODES = {"method_invocation", "object_creation_expression"}


@dataclass
class _Frame:
    returns: list[Val] = field(default_factory=list)
    locals: set[str] = field(default_factory=set)
    exits: list[dict[str, Val]] = field(default_factory=list)  # shared state at each return
    own_object: bool = False  # called on ``this``


class JavaFlow(StmtMixin, FieldMixin, ExprMixin):
    def __init__(
        self, source: bytes, root: Any, target_row: int, family: str, end_row: int | None = None,
        *, project: Any = None, path: str | None = None,
    ) -> None:
        self.project = project  # ProjectIndex for cross-file calls
        self.path = path
        self.target_path = path  # sinks are only recorded inside this file
        self.src = source
        self.root = root
        self.target_row = target_row
        self.end_row = max(target_row, end_row if end_row is not None else target_row)
        self.family = family
        self.env: dict[str, Val] = {}
        self.sink_taints: list[Taint] = []
        self.uncertain = False
        self.escaped_sink = False  # some sink input is only safe because it was escaped
        self.frames: list[_Frame] = []
        self.jumps: list[list[dict[str, Val]]] = []  # environments at break/continue, per open loop
        self.call_stack: list[int] = []
        self.methods: dict[str, list[Any]] = {}
        self.local_classes: set[str] = set()
        self.walked_methods: set[int] = set()
        self.field_consts: dict[str, Val] = {}
        self.field_names: set[str] = set()
        self.mutable_fields: set[str] = set()  # declared without ``final``
        self._index(root)
        self._index_constant_fields()

    # ----------------------------------------------------------- utilities
    def text(self, node: Any) -> str:
        return self.src[node.start_byte:node.end_byte].decode("utf-8", "replace") if node is not None else ""

    def _index(self, node: Any) -> None:
        for child in node.named_children:
            if child.type in {"method_declaration", "constructor_declaration"}:
                self.methods.setdefault(self.text(child.child_by_field_name("name")), []).append(child)
            if child.type in {"class_declaration", "local_class_declaration"}:
                self.local_classes.add(self.text(child.child_by_field_name("name")))
            if child.type == "field_declaration":
                is_final = any(c.type == "modifiers" and "final" in self.text(c).split() for c in child.children)
                for decl in (c for c in child.named_children if c.type == "variable_declarator"):
                    self.field_names.add(self.text(decl.child_by_field_name("name")))
                    if not is_final:
                        self.mutable_fields.add(self.text(decl.child_by_field_name("name")))
            self._index(child)

    def _index_constant_fields(self) -> None:
        """Fields that hold a compile-time constant for the whole file.

        ``static final`` fields with a literal initialiser, plus fields with a
        literal initialiser that are never assigned anywhere else in the file
        (Java's "effectively final"). Lets ``if (PRIVATE_FINAL_TRUE)`` /
        ``if (privateFive == 5)`` guards fold instead of forking.
        """
        assigned: set[str] = set()
        candidates: dict[str, Any] = {}
        stack = [self.root]
        while stack:
            n = stack.pop()
            if n.type == "field_declaration":
                for decl in (c for c in n.named_children if c.type == "variable_declarator"):
                    value = decl.child_by_field_name("value")
                    if value is not None:
                        candidates[self.text(decl.child_by_field_name("name"))] = value
            elif n.type in {"assignment_expression", "update_expression"}:
                target = n.child_by_field_name("left") or (n.named_children[0] if n.named_children else None)
                if target is not None:
                    assigned.add(self.text(target).split(".")[-1])
            stack.extend(n.named_children)
        for name, value in candidates.items():
            if name in assigned:
                continue
            folded = self.eval(value)
            if folded.const is not NO_CONST:
                self.field_consts[name] = folded

    def has_local_class(self, name: str) -> bool:
        return name in self.local_classes or (self.project is not None and self.project.has_class(name))

    _CTX_FIELDS = ("src", "path", "root", "methods", "local_classes", "field_consts", "field_names",
                   "mutable_fields")

    def file_context(self) -> tuple:
        return tuple(getattr(self, f) for f in self._CTX_FIELDS)

    def _set_context(self, ctx: tuple) -> None:
        for f, v in zip(self._CTX_FIELDS, ctx, strict=True):
            setattr(self, f, v)

    def on_call(self, kind: str, name: str, receiver: Val, args: list[Val], node: Any) -> None:
        """Hook for every call / constructor evaluated. Detector overrides it."""

    def _spans_target(self, node: Any) -> bool:
        """Node overlaps the finding's [start, end] line range (in its file)."""
        if self.path != self.target_path:
            return False
        return node.start_point[0] <= self.end_row and node.end_point[0] >= self.target_row

    def ident(self, method: Any) -> tuple[str | None, int]:
        return (self.path, method.start_byte)

    # ------------------------------------------------------------- methods
    def _param_vals(self, method: Any, args: list[Val] | None) -> dict[str, Val]:
        params = method.child_by_field_name("parameters")
        out: dict[str, Val] = {}
        if params is None:
            return out
        decls = [p for p in params.named_children if p.type in {"formal_parameter", "spread_parameter"}]
        for i, p in enumerate(decls):
            name = self.text(p.child_by_field_name("name")) or self.text(p.named_children[-1])
            ptype = self.text(p.child_by_field_name("type"))
            if args is not None and i < len(args):
                out[name] = args[i]
            elif any(t in ptype for t in m.REQUEST_TYPES):
                out[name] = Val(kind="request")
            elif any(t in ptype for t in m.RESPONSE_TYPES):
                out[name] = Val(kind="response")
            elif any(t in ptype for t in m.CLEAN_PARAM_TYPES):
                out[name] = CLEAN
            else:
                out[name] = UNKNOWN
        return out

    def run_method(
        self, method: Any, args: list[Val] | None = None, *, src: bytes | None = None,
        path: str | None = None, inherit: dict[str, Val] | None = None,
        capture: dict[str, Val] | None = None, own_object: bool = False,
    ) -> Val:
        body = method.child_by_field_name("body")
        if body is None:
            return UNKNOWN
        saved_env, saved_ctx = self.env, self.file_context()
        if path is not None and path != self.path and self.project is not None:
            # Entering another file: its source, methods, classes and constant
            # fields must be in scope, not the caller's.
            self._set_context(self.project.context_for(path))
        # Same-class calls see the caller's field state (``this.x`` / bare
        # field names): a field set in bad() and read in badSink() must flow.
        params = self._param_vals(method, args)
        self.env = {**(inherit or {}), **(self.statics() if self.call_stack else {}), **params}
        self.frames.append(_Frame(locals=set(params), own_object=own_object))
        self.call_stack.append(self.ident(method))
        self.walked_methods.add(self.ident(method))
        try:
            self.walk(body)
            if capture is not None:
                # Constructor: export field state (``this.x`` and bare ``x``).
                for k, v in self.env.items():
                    name = k[5:] if k.startswith("this.") else k
                    if k.startswith("this.") or k in self.field_names:
                        capture[name] = v
        finally:
            state = self.shared_state(own_object)
            frame = self.frames.pop()
            self.call_stack.pop()
            ends = [*frame.exits, state]
            self.env = saved_env
            self._set_context(saved_ctx)
            hidden = self.frames[-1].locals if self.frames else set()
            for key in {k for end in ends for k in end} - hidden if self.call_stack else ():
                before = saved_env.get(key, UNKNOWN)
                self.env[key] = functools.reduce(join, [end.get(key, before) for end in ends])
        if not frame.returns:
            return CLEAN
        out = frame.returns[0]
        for r in frame.returns[1:]:
            out = join(out, r)
        return out

    def construct(self, cls: str, args: list[Val]) -> dict[str, Val] | None:
        """Run ``cls``'s constructor with ``args``; return its field state."""
        if self.project is not None and cls not in self.local_classes:
            ctors = [(c, p) for c, _, p in self.project.methods(cls, cls) if self._arity(c) == len(args)]
        else:
            ctors = [(c, None) for c in self.methods.get(cls, []) if c.type == "constructor_declaration"
                     and self._arity(c) == len(args)]
        if not ctors and not args:
            return {}  # default constructor: nothing stored yet
        if len(ctors) != 1 or len(self.call_stack) >= _MAX_DEPTH:
            self.forget_statics()
            return None  # none / overloaded / too deep: field state unknown
        fields: dict[str, Val] = {}
        self.run_method(ctors[0][0], args, path=ctors[0][1], capture=fields)
        return fields

    def call_local(
        self, name: str, args: list[Val], node: Any, cls: str | None = None, receiver_fields: dict[str, Val] | None = None,
    ) -> Val | None:
        external = cls is not None and cls not in self.local_classes and self.project is not None
        if external:
            targets = [(c, src, path) for c, src, path in self.project.methods(cls, name) if self._arity(c) == len(args)]
        else:
            targets = [(c, None, None) for c in self.methods.get(name, []) if self._arity(c) == len(args)]
        if not targets:
            return None
        if len(self.call_stack) >= _MAX_DEPTH or any((p or self.path, c.start_byte) in self.call_stack for c, _, p in targets):
            self.uncertain = True
            return UNKNOWN
        if receiver_fields is not None:
            inherit = dict(receiver_fields)  # method on an object we constructed
        else:
            inherit = None if external else {k: v for k, v in self.env.items() if k in self.field_names or k.startswith("this.")}
        result = None
        for cand, src, path in targets:
            own = receiver_fields is None and not external
            ret = self.run_method(cand, args, src=src, path=path, inherit=inherit, own_object=own)
            result = ret if result is None else join(result, ret)
        return result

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

    def _arity(self, method: Any) -> int:
        params = method.child_by_field_name("parameters")
        return 0 if params is None else sum(p.type == "formal_parameter" for p in params.named_children)

    def _record_sink(self, stmt: Any) -> None:
        calls = []
        stack = [stmt]
        while stack:
            n = stack.pop()
            # Every call in the innermost statement: scanners report the
            # statement's first line while the sink call may start below it.
            if n.type in _CALL_NODES:
                calls.append(n)
            stack.extend(n.named_children)
        if not calls:
            self.uncertain = True
            return
        for call in calls:
            inputs = self._args(call)
            obj = call.child_by_field_name("object")
            if obj is not None and obj.type == "identifier" and self.text(obj) in self.env:
                receiver = self.env[self.text(obj)]
                # An LDAP connection of unknown origin says nothing about the query sent over it.
                is_connection = self.family == m.LDAP_SEARCH[1] and self.text(call.child_by_field_name("name")) == "search"
                tainted = receiver.dangerous_for(self.family) == Taint.TAINTED
                if not is_connection or tainted or not inputs or self._was_configured(call, obj):
                    inputs.append(receiver)
            taint = max((v.dangerous_for(self.family) for v in inputs), default=Taint.CLEAN)
            self.sink_taints.append(taint)
            self.escaped_sink = self.escaped_sink or any(leans_on_sanitizer(v, self.family) for v in inputs)


__all__ = ["JavaFlow"]
