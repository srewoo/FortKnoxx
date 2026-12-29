"""Statement walker + verdict for the Java dataflow verifier.

Given (source, finding line, CWE family) it answers: can attacker data
reach the sink on that line? It walks every method in the file as an entry
point, follows same-file helper calls (depth-limited), folds constant
conditions / switches so dead branches are skipped, and records the taint of
every sink argument it meets on the finding line.
"""

from __future__ import annotations

from typing import Any

from .java_constants import ConstantsMixin
from .java_expr import ExprMixin
from .java_fields import FieldMixin
from .java_index import index_names
from .java_methods import Frame, MethodsMixin
from .java_sinks import SinkMixin
from .java_stmt import StmtMixin
from .values import Taint, Val


class JavaFlow(MethodsMixin, ConstantsMixin, SinkMixin, StmtMixin, FieldMixin, ExprMixin):
    def __init__(
        self,
        source: bytes,
        root: Any,
        target_row: int,
        family: str,
        end_row: int | None = None,
        *,
        project: Any = None,
        path: str | None = None,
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
        self.vacuous = False  # a statement on the line gave the sink no input to judge
        self.frames: list[Frame] = []
        self.jumps: list[list[dict[str, Val]]] = []  # environments at break/continue, per open loop
        self.call_stack: list[int] = []
        self.methods: dict[str, list[Any]] = {}
        self.local_classes: set[str] = set()
        self.walked_methods: set[int] = set()
        self.field_consts: dict[str, Val] = {}
        self.field_names: set[str] = set()
        self.mutable_fields: set[str] = set()  # declared without ``final``
        names = index_names(root, self.text)
        self.imports, self.static_imports = names.imports, names.static_imports
        self.wildcards, self.types, self.fixed_fields = names.wildcards, names.types, names.fixed_fields
        self._index(root)
        if project is not None and path is not None:
            project.open_context(path, self.file_context())
        self._index_constant_fields()

    # ----------------------------------------------------------- utilities
    def text(self, node: Any) -> str:
        return (
            self.src[node.start_byte : node.end_byte].decode("utf-8", "replace") if node is not None else ""
        )

    def _index(self, node: Any) -> None:
        for child in node.named_children:
            if child.type in {"method_declaration", "constructor_declaration"}:
                self.methods.setdefault(self.text(child.child_by_field_name("name")), []).append(child)
            if child.type in {"class_declaration", "local_class_declaration"}:
                self.local_classes.add(self.text(child.child_by_field_name("name")))
            if child.type == "field_declaration":
                is_final = any(
                    c.type == "modifiers" and "final" in self.text(c).split() for c in child.children
                )
                for decl in (c for c in child.named_children if c.type == "variable_declarator"):
                    self.field_names.add(self.text(decl.child_by_field_name("name")))
                    if not is_final:
                        self.mutable_fields.add(self.text(decl.child_by_field_name("name")))
            self._index(child)

    def has_local_class(self, name: str) -> bool:
        return name in self.local_classes or (self.project is not None and self.project.has_class(name))

    _CTX_FIELDS = (
        "src",
        "path",
        "root",
        "methods",
        "local_classes",
        "field_consts",
        "field_names",
        "mutable_fields",
        "imports",
        "static_imports",
        "wildcards",
        "types",
        "fixed_fields",
    )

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


__all__ = ["JavaFlow"]
