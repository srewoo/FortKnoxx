"""Scope runner for the Go dataflow verifier: file index and function entry."""

from __future__ import annotations

from typing import Any

from . import go_model as gm
from .go_call import CallMixin
from .go_ctrl import CtrlMixin
from .go_decl import DeclMixin
from .go_expr import ExprMixin
from .go_nodes import field, imports_of, named, string_value, text, walk
from .go_results import ResultMixin
from .go_scope import Env, Hazards, hazards
from .go_sinks import SinkMixin
from .go_stmt import StmtMixin
from .go_values import CLEAN, UNKNOWN, Val, fresh, join
from .values import Taint

_FUNCTIONS = ("function_declaration", "method_declaration", "func_literal")


class GoFlow(CtrlMixin, DeclMixin, StmtMixin, CallMixin, ResultMixin, SinkMixin, ExprMixin):
    def __init__(
        self,
        root: Any,
        family: str,
        target_row: int = -1,
        end_row: int = -1,
        *,
        resolver: Any = None,
    ) -> None:
        self.root, self.family = root, family
        self.target_row, self.end_row = target_row, max(target_row, end_row)
        self.resolver = resolver  # cross-file helper lookup (go_project)
        self.env = Env()
        self.hazard = Hazards()
        self.sink_taints: list[Taint] = []
        self.flagged: list[tuple[str, Taint]] = []  # variables defined on the flagged line
        self.uncertain = self.dead_hit = False
        self.visited: set[int] = set()
        self.resolved: set[int] = set()  # calls analysed through a helper
        self.dead_ranges: list[tuple[int, int]] = []
        self.breaks: list[list[Env]] = []
        self.continues: list[list[Env]] = []
        self.returns: list[list[Val]] = []
        self.result_names: list[str] = []
        self.prefixes: dict[int, str] = {}
        self.keep_alive: list[Val] = []
        self.imports, self.dot_import = imports_of(root)
        self.consts: dict[str, Val] = {}
        self.package_vars: set[str] = set()
        self.declared_funcs: set[str] = set()
        self.plain_structs: set[str] = set()
        self.risky_html = self.open_host = False
        self._index()

    # ------------------------------------------------------------ indexing
    def _index(self) -> None:
        with_methods: set[str] = set()
        structs: set[str] = set()
        for node in named(self.root):
            if node.type == "const_declaration":
                self._s_const_declaration(node)
                self.consts.update(self.env.scopes[0])
                self.env = Env(self.consts)
            elif node.type == "var_declaration":
                self.package_vars.update(
                    text(n)
                    for spec in walk(node)
                    if spec.type == "var_spec"
                    for n in spec.children_by_field_name("name")
                )
            elif node.type == "function_declaration":
                self.declared_funcs.add(text(field(node, "name")))
            elif node.type == "method_declaration":
                receiver = text(field(node, "receiver")).strip("()").split()
                with_methods.add(receiver[-1].lstrip("*") if receiver else "")
            elif node.type == "type_declaration":
                structs.update(
                    text(field(s, "name"))
                    for s in named(node)
                    if field(s, "type") is not None and field(s, "type").type == "struct_type"
                )
        self.plain_structs = structs - with_methods
        self.env = Env()
        literals = [
            string_value(n) or text(n)[1:-1]
            for n in walk(self.root)
            if n.type in {"interpreted_string_literal", "raw_string_literal"}
        ]
        shared = self.resolver.markup_flags(self.imports) if self.resolver is not None else (False, False)
        self.risky_html = shared[0] or any(gm.RISKY_HTML.search(t) for t in literals)
        self.open_host = shared[1] or any(gm.OPEN_HOST.search(t) for t in literals)

    # ------------------------------------------------------------ names & types
    def qualified(self, node: Any) -> str | None:
        """``import/path.Name`` for a selector on a package, else ``None``."""
        operand = field(node, "operand")
        if operand is None or operand.type != "identifier":
            return None
        alias = text(operand)
        if self.env.lookup(alias) is not None or alias not in self.imports:
            return None
        return f"{self.imports[alias]}.{text(field(node, 'field'))}"

    def type_name(self, node: Any) -> str:
        bare = text(node).lstrip("*")
        alias, _, name = bare.rpartition(".")
        return f"{self.imports.get(alias, alias)}.{name}" if alias else bare

    def is_client_type(self, node: Any) -> bool:
        return self.type_name(node) in gm.CLIENT_TYPES

    def outer_name(self, name: str) -> Val:
        if self.resolver is not None and self.resolver.constant(name):
            return CLEAN
        return fresh(Taint.UNKNOWN)

    def helper_call(self, node: Any, name: str, args: list[Val]) -> Val | None:
        if self.resolver is None or self.env.lookup(name) is not None:
            return None
        found = self.resolver.call(self, node, name, args)
        if found is not None:
            self.resolved.add(node.id)
        return found

    def in_target(self, node: Any) -> bool:
        return node.start_point[0] <= self.end_row and node.end_point[0] >= self.target_row

    def starts_in_target(self, node: Any) -> bool:
        return self.target_row <= node.start_point[0] <= self.end_row

    # ------------------------------------------------------------ functions
    def param_value(self, type_node: Any) -> Val:
        kind = self.type_name(type_node)
        if type_node is not None and type_node.type != "slice_type":
            if kind in gm.REQUEST_TYPES:
                return fresh(Taint.TAINTED, kind="request")
            if kind in gm.WRITER_TYPES:
                return fresh(Taint.UNKNOWN, kind="writer")
            if kind in gm.CLIENT_TYPES:
                return fresh(Taint.UNKNOWN, kind="client")
        return fresh(Taint.UNKNOWN)

    def _bind_params(self, fn: Any, args: list[Val] | None) -> None:
        position = 0
        for part in ("receiver", "parameters"):
            for decl in named(field(fn, part)):
                type_node = field(decl, "type")
                for name_node in decl.children_by_field_name("name"):
                    given = args is not None and part == "parameters" and position < len(args)
                    value = args[position] if given else self.param_value(type_node)
                    if decl.type == "variadic_parameter_declaration":
                        value = fresh(value.stored() if given else Taint.UNKNOWN)
                    self.declare(text(name_node), value)
                    position += part == "parameters"

    def _bind_results(self, fn: Any) -> None:
        self.result_names = []
        result = field(fn, "result")
        if result is None or result.type != "parameter_list":
            return
        for decl in named(result):
            for name_node in decl.children_by_field_name("name"):
                self.result_names.append(text(name_node))
                self.declare(text(name_node), self.zero_value(field(decl, "type")))

    def _body(self, fn: Any, args: list[Val] | None) -> None:
        self._bind_params(fn, args)
        self._bind_results(fn)
        body = field(fn, "body")
        if body is not None:
            self.run_stmts(named(body))

    def run_function(self, fn: Any, args: list[Val] | None = None) -> None:
        self.hazard = hazards(fn)
        if self.hazard.fatal:
            self.uncertain = True
            return
        self.env = Env()
        self.env.push()
        self._body(fn, args)

    def run_closure(self, node: Any) -> None:
        """A literal may run later: captured variables that change are unknown."""
        saved = (self.env, self.breaks, self.continues, self.returns, self.result_names)
        self.env = self.env.fork()
        for name in self.env.names():
            current = self.env.lookup(name)
            captured = current is not None and current.kind != "request"
            if captured and (name in self.hazard.mutable or current.cell is not None):
                self.env.set(name, join(current, UNKNOWN))
        self.env.push()
        self.breaks, self.continues, self.returns = [], [], []
        self._body(node, None)
        self.env, self.breaks, self.continues, self.returns, self.result_names = saved


def outermost_function(root: Any, row: int) -> Any | None:
    """The top-most function or literal spanning ``row``."""
    stack = [root]
    while stack:
        node = stack.pop()
        if not node.start_point[0] <= row <= node.end_point[0]:
            continue
        if node.type in _FUNCTIONS:
            return node
        stack.extend(reversed(named(node)))
    return None
