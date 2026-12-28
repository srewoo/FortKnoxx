"""Imports and uses of imported names in Python files, read with ``ast``."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from .files import Walk, is_test

_MODULE_LIKE = re.compile(r"^[A-Za-z_][\w.]{0,79}$")
_IMPORTERS = frozenset({"importlib.import_module", "import_module", "__import__"})


@dataclass
class PyFile:
    path: str
    test: bool
    lines: list[str]
    imports: dict[str, int] = field(default_factory=dict)  # dotted name -> first line
    uses: dict[str, int] = field(default_factory=dict)  # resolved dotted name -> first line
    attrs: dict[str, int] = field(default_factory=dict)  # attribute name -> first line
    strings: set[str] = field(default_factory=set)
    dynamic: list[int] = field(default_factory=list)  # lines that import a name worked out at run time

    def text(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""


class _Reader(ast.NodeVisitor):
    def __init__(self, out: PyFile) -> None:
        self.out = out
        self.names: dict[str, str] = {}  # local name -> what it stands for

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.out.imports.setdefault(alias.name, node.lineno)
            if alias.asname:
                self.names[alias.asname] = alias.name
            else:
                head = alias.name.split(".")[0]
                self.names[head] = head

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level or not node.module:
            return  # a relative import is the project's own code
        self.out.imports.setdefault(node.module, node.lineno)
        for alias in node.names:
            if alias.name == "*":
                continue
            full = f"{node.module}.{alias.name}"
            self.out.imports.setdefault(full, node.lineno)
            self.names[alias.asname or alias.name] = full

    def _dotted(self, node: ast.AST) -> str | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name) or node.id not in self.names:
            return None
        return ".".join([self.names[node.id], *reversed(parts)])

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.out.attrs.setdefault(node.attr, node.lineno)
        full = self._dotted(node)
        if full:
            self.out.uses.setdefault(full, node.lineno)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load) and node.id in self.names:
            self.out.uses.setdefault(self.names[node.id], node.lineno)

    def visit_Call(self, node: ast.Call) -> None:
        called = self._dotted(node.func) or (node.func.id if isinstance(node.func, ast.Name) else "")
        if called in _IMPORTERS:
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                self.out.imports.setdefault(first.value, node.lineno)
            else:
                self.out.dynamic.append(node.lineno)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and _MODULE_LIKE.match(node.value):
            self.out.strings.add(node.value)


def scan_python(root: str, walk: Walk) -> list[PyFile]:
    """One record per file that parsed; the rest are listed in ``walk.unread``."""
    found: list[PyFile] = []
    for rel, text in walk.source(root, (".py",)):
        record = PyFile(path=rel, test=is_test(rel), lines=text.splitlines())
        try:
            tree = ast.parse(text)
            reader = _Reader(record)
            # Imports first: a function may use a name that is imported further down the file.
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    reader.visit_Import(node)
                elif isinstance(node, ast.ImportFrom):
                    reader.visit_ImportFrom(node)
            reader.visit(tree)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            walk.unread.append(rel)
            continue
        found.append(record)
    return found
