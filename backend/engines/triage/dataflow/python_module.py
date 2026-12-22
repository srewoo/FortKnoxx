"""Name bindings of one Python scope (module or function body).

Records every construct that can (re)bind a name, so a caller can insist that
a name means exactly one thing before trusting it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

_DYNAMIC = re.compile(rb"\b(?:globals|exec|eval)\s*\(|\bdef\s+__getattr__\b")


@dataclass(frozen=True)
class Binding:
    kind: str  # def | class | decorated | assign | import | from | other
    node: Any
    direct: bool  # a plain top-level statement (not under if/try/for/with)
    module: str = ""  # import / from: the dotted module
    level: int = 0  # from: number of leading dots
    name: str = ""  # from: the imported name; import: "" when aliased


def text(node: Any) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def walk(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(cur.named_children)


def targets(node: Any):
    """Identifiers bound by an assignment target (not ``a.b`` / ``a[b]``)."""
    stack = [node] if node is not None else []
    while stack:
        cur = stack.pop()
        if cur.type == "identifier":
            yield text(cur)
        elif cur.type not in {"attribute", "subscript"}:
            stack.extend(cur.named_children)


@dataclass
class Scope:
    bindings: dict[str, list[Binding]] = field(default_factory=dict)
    stars: list[tuple[str, int]] = field(default_factory=list)

    def add(self, name: str, binding: Binding) -> None:
        self.bindings.setdefault(name, []).append(binding)

    def single(self, name: str) -> Binding | None:
        """The one unconditional binding of ``name``, else ``None``."""
        found = self.bindings.get(name, [])
        if not found or not all(b.direct for b in found):
            return None
        if len(found) == 1:
            return found[0]
        # ``import os`` + ``import os.path`` bind the same module object.
        same = all(b.kind == "import" and b.name and b.name == found[0].name for b in found)
        return found[0] if same else None


def module_part(node: Any) -> tuple[str, int]:
    """``(dotted, level)`` of a from-import's module_name."""
    raw = "".join(text(node).split())
    stripped = raw.lstrip(".")
    return stripped, len(raw) - len(stripped)


def _add_import(scope: Scope, node: Any, direct: bool) -> None:
    for child in node.named_children:
        if child.type == "aliased_import":
            full = text(child.child_by_field_name("name"))
            alias = text(child.child_by_field_name("alias"))
            scope.add(alias, Binding("import", node, direct, module=full))
        elif child.type == "dotted_name":
            head = text(child).split(".")[0]
            scope.add(head, Binding("import", node, direct, module=head, name=head))


def _add_from(scope: Scope, node: Any, direct: bool) -> None:
    module, level = module_part(node.child_by_field_name("module_name"))
    if any(c.type == "wildcard_import" for c in node.named_children):
        scope.stars.append((module, level))
    for child in node.children_by_field_name("name"):
        if child.type == "aliased_import":
            name = text(child.child_by_field_name("name"))
            alias = text(child.child_by_field_name("alias"))
        else:
            name = alias = text(child)
        scope.add(alias, Binding("from", node, direct, module=module, level=level, name=name))


def _visit(scope: Scope, node: Any, direct: bool) -> bool:
    """Record what ``node`` binds; ``False`` when its children must not be walked."""
    kind = node.type
    if kind in {"function_definition", "class_definition"}:
        label = "def" if kind == "function_definition" else "class"
        scope.add(text(node.child_by_field_name("name")), Binding(label, node, direct))
        return False
    if kind == "decorated_definition":
        inner = node.child_by_field_name("definition")
        scope.add(text(inner.child_by_field_name("name")), Binding("decorated", node, direct))
        return False
    if kind == "import_statement":
        _add_import(scope, node, direct)
    elif kind == "import_from_statement":
        _add_from(scope, node, direct)
    elif kind == "assignment":
        for name in targets(node.child_by_field_name("left")):
            scope.add(name, Binding("assign", node, direct))
    elif kind in {"augmented_assignment", "for_statement", "for_in_clause"}:
        for name in targets(node.child_by_field_name("left")):
            scope.add(name, Binding("other", node, direct))
    elif kind == "named_expression":
        scope.add(text(node.child_by_field_name("name")), Binding("other", node, False))
    elif kind in {"as_pattern_target", "delete_statement", "case_pattern", "global_statement"}:
        for name in targets(node):
            scope.add(name, Binding("other", node, False))
    return True


def scope_of(root: Any) -> Scope:
    scope = Scope()
    stack = [(child, True) for child in root.named_children]
    while stack:
        node, direct = stack.pop()
        if not _visit(scope, node, direct):
            continue
        keep = direct and node.type in {"expression_statement", "assignment"}
        stack.extend((child, keep) for child in node.named_children)
    return scope


@dataclass(eq=False)
class Module:
    path: Path
    source: bytes
    root: Any

    @cached_property
    def scope(self) -> Scope:
        return scope_of(self.root)

    @cached_property
    def dynamic(self) -> bool:
        """Names may be (re)bound behind our back: trust nothing in here."""
        return bool(_DYNAMIC.search(self.source))

    @cached_property
    def imports(self) -> dict[str, str]:
        """alias -> dotted origin, for matching sanitizer spellings."""
        out: dict[str, str] = {}
        for alias, found in self.scope.bindings.items():
            for b in found:
                if b.kind == "from":
                    out[alias] = f"{b.module}.{b.name}"
                elif b.kind == "import" and not b.name:
                    out[alias] = b.module
        return out
