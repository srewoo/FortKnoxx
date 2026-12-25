"""Scope runner for the Python dataflow verifier.

Because the analysis is intraprocedural, a sink's taint depends only on its
enclosing function (plus constant module globals). So instead of walking every
function we run just the one that contains the finding.
"""

from __future__ import annotations

from typing import Any

from . import python_model as pm
from .python_call import CallMixin
from .python_ctrl import CtrlMixin
from .python_env import assigned_names
from .python_expr import ExprMixin
from .python_names import module_definitions
from .python_stmt import StmtMixin
from .values import TAINTED, UNKNOWN, Taint, Val


class PythonFlow(CtrlMixin, StmtMixin, CallMixin, ExprMixin):
    def __init__(
        self, source: bytes, root: Any, target_row: int, family: str, end_row: int | None = None
    ) -> None:
        self.src = source
        self.root = root
        self.target_row = target_row
        self.end_row = max(target_row, end_row if end_row is not None else target_row)
        self.family = family
        self.env: dict[str, Val] = {}
        self.sink_taints: list[Taint] = []
        self.uncertain = False
        self.dead_hit = False
        self.pinned: set[str] = set()
        self.imports: dict[str, str] = {}
        self.module_consts: dict[str, Val] = {}
        self.defined = module_definitions(root)
        self.pinned_everywhere: set[str] = set()
        self._index()

    # ------------------------------------------------------------ indexing
    def _index(self) -> None:
        counts: dict[str, int] = {}
        for node in _walk(self.root):
            if node.type == "import_statement":
                self._index_import(node)
            elif node.type == "import_from_statement":
                self._index_from_import(node)
            elif node.type in {"global_statement", "nonlocal_statement"}:
                self.pinned_everywhere.update(self.text(c) for c in node.named_children)
        for stmt in self.root.named_children:
            for name in assigned_names(stmt, self.text) if stmt.type not in _SCOPES else ():
                counts[name] = counts.get(name, 0) + 1
        for stmt in self.root.named_children:
            self._index_const(stmt, counts)

    def _index_import(self, node: Any) -> None:
        for child in node.named_children:
            if child.type == "dotted_name":
                head = self.text(child).split(".")[0]
                self.imports.setdefault(head, head)
            elif child.type == "aliased_import":
                alias = self.text(child.child_by_field_name("alias"))
                self.imports[alias] = self.text(child.child_by_field_name("name"))

    def _index_from_import(self, node: Any) -> None:
        module = self.text(node.child_by_field_name("module_name"))
        for child in node.children_by_field_name("name"):
            if child.type == "aliased_import":
                name, alias = (
                    self.text(child.child_by_field_name("name")),
                    self.text(child.child_by_field_name("alias")),
                )
            else:
                name = alias = self.text(child)
            self.imports[alias] = f"{module}.{name}"

    def _index_const(self, stmt: Any, counts: dict[str, int]) -> None:
        if stmt.type != "expression_statement" or not stmt.named_children:
            return
        assign = stmt.named_children[0]
        left = assign.child_by_field_name("left") if assign.type == "assignment" else None
        right = assign.child_by_field_name("right") if left is not None else None
        if left is None or right is None or left.type != "identifier":
            return
        name = self.text(left)
        if counts.get(name) != 1 or name in self.pinned_everywhere:
            return
        if any(n.type in {"call", "lambda"} for n in _walk(right)):
            return
        val = self.eval(right)
        if val.taint == Taint.CLEAN and val.container is None and val.kind is None:
            self.module_consts[name] = val

    # ------------------------------------------------------------ scopes
    def attach(self, session: Any) -> None:
        """Enable project helpers; drop constants that other files rebind."""
        self.session = session
        project = session.project
        unsafe = project.blind or session.module.dynamic
        self.module_consts = {
            k: v for k, v in self.module_consts.items() if not unsafe and k not in project.rebound
        }

    def run_module(self) -> None:
        self.env = {}
        self.run_block(self.root)

    def run_function(self, fn: Any, decorators: list[Any]) -> None:
        route = any(self._is_route(d) for d in decorators)
        if self.session is not None:
            self.session.enter(fn)
        shadowed = _param_names(fn, self) | self._enclosing_locals(fn)
        self.env = {k: v for k, v in self.module_consts.items() if k not in shadowed}
        params = fn.child_by_field_name("parameters")
        for param in params.named_children if params is not None else []:
            name, ann, default = self._param_parts(param)
            if name is None:
                continue
            self.env[name] = self._param_value(name, ann, default, route)
        self.run_block(fn.child_by_field_name("body"))

    def _enclosing_locals(self, fn: Any) -> set[str]:
        """Names bound by outer functions: a closure sees those, not the module constant."""
        out: set[str] = set()
        outer = fn.parent
        while outer is not None:
            if outer.type == "function_definition":
                out |= assigned_names(outer.child_by_field_name("body"), self.text) | _param_names(
                    outer, self
                )
            outer = outer.parent
        return out

    def _is_route(self, decorator: Any) -> bool:
        expr = decorator.named_children[0] if decorator.named_children else None
        target = expr.child_by_field_name("function") if expr is not None and expr.type == "call" else expr
        return (
            target is not None
            and target.type == "attribute"
            and (self.text(target.child_by_field_name("attribute")) in pm.ROUTE_DECORATORS)
        )

    def _param_parts(self, param: Any) -> tuple[str | None, str, Any]:
        kind = param.type
        if kind == "identifier":
            return self.text(param), "", None
        if kind in {"list_splat_pattern", "dictionary_splat_pattern"}:
            return (self.text(param.named_children[0]) if param.named_children else None), "*", None
        if kind in {"typed_parameter", "default_parameter", "typed_default_parameter"}:
            ident = param.child_by_field_name("name") or next(
                (c for c in param.named_children if c.type == "identifier"), None
            )
            ann = param.child_by_field_name("type")
            return (
                (self.text(ident) if ident is not None else None),
                self.text(ann),
                param.child_by_field_name("value"),
            )
        return None, "", None

    def _param_value(self, name: str, ann: str, default: Any, route: bool) -> Val:
        if name in {"self", "cls"}:
            return UNKNOWN
        if name == "request" or "Request" in ann:
            return Val(taint=Taint.TAINTED, kind="request")
        if default is not None and self.text(default).startswith(("Depends(", "Security(")):
            return UNKNOWN
        return TAINTED if route else UNKNOWN


_SCOPES = {"function_definition", "decorated_definition", "class_definition"}


def _walk(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(cur.named_children)


def _param_names(fn: Any, flow: PythonFlow) -> set[str]:
    params = fn.child_by_field_name("parameters")
    return {
        n for p in (params.named_children if params is not None else []) if (n := flow._param_parts(p)[0])
    }
