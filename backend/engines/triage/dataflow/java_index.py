"""Per-file facts for the Java engine: imports, declared types and fixed fields."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import java_jdk as jdk
from .java_names import simple_type

_DECLARED = {
    "local_variable_declaration",
    "field_declaration",
    "formal_parameter",
    "spread_parameter",
    "enhanced_for_statement",
    "resource",
}


@dataclass
class FileNames:
    imports: dict[str, str] = field(default_factory=dict)  # simple name -> qualified
    static_imports: dict[str, str] = field(default_factory=dict)  # member -> owning class
    wildcards: list[str] = field(default_factory=list)
    types: dict[str, set[str]] = field(default_factory=dict)  # variable -> declared types
    fixed_fields: set[str] = field(default_factory=set)  # set at class load, before any request


def index_names(root: Any, text: Any) -> FileNames:
    out = FileNames()
    constants: list[tuple[str, Any]] = []
    classes: set[str] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        if node.type == "import_declaration":
            _add_import(out, text(node))
        elif node.type in _DECLARED:
            _add_types(out, node, text)
        elif node.type == "enum_constant":
            out.fixed_fields.add(text(node.child_by_field_name("name")))
        if node.type in {"field_declaration", "constant_declaration"}:
            constants.extend(_constants(node, text))
        elif node.type == "class_declaration":
            classes.add(text(node.child_by_field_name("name")))
    _Initialisers(out, classes, text).settle(constants)
    return out


def _add_import(out: FileNames, line: str) -> None:
    words = line.replace(";", " ").split()[1:]
    static = words[0] == "static"
    path = "".join(words[1:] if static else words)
    owner, _, last = path.rpartition(".")
    if last == "*":
        out.wildcards.append(owner)
    elif static:
        out.static_imports[last] = owner
    else:
        out.imports[last] = path


def _add_types(out: FileNames, node: Any, text: Any) -> None:
    declared = node.child_by_field_name("type")
    if declared is None and node.type == "spread_parameter":
        declared = node.named_children[0]
    if declared is None:
        return
    names = [c for c in node.named_children if c.type == "variable_declarator"] or [node]
    for item in names:
        name = item.child_by_field_name("name")
        if name is not None:
            array = "[" in text(declared) or item.child_by_field_name("dimensions") is not None
            out.types.setdefault(text(name), set()).add(simple_type(text(declared)) + ("[]" if array else ""))


def _constants(node: Any, text: Any) -> list[tuple[str, Any]]:
    """``static final`` text and numbers (every constant of an interface is one), with initialisers."""
    words = {w for c in node.children if c.type == "modifiers" for w in text(c).split()}
    constant = node.type == "constant_declaration" or {"static", "final"} <= words
    declared = node.child_by_field_name("type")
    if not constant or declared is None or simple_type(text(declared)) not in jdk.IMMUTABLE_TYPES:
        return []
    if "[" in text(declared):
        return []
    items = (c for c in node.named_children if c.type == "variable_declarator")
    return [(text(c.child_by_field_name("name")), c.child_by_field_name("value")) for c in items]


_OPERATIONS = {"binary_expression", "unary_expression", "parenthesized_expression", "ternary_expression"}
_CONFIGURATION = frozenset({"getProperty", "getenv", "lineSeparator"})


class _Initialisers:
    """Which constants are made only of literals, each other, the JDK and configuration.

    One filled by any other call may hold whatever that code loaded at start-up.
    """

    def __init__(self, names: FileNames, classes: set[str], text: Any) -> None:
        self.names, self.classes, self.text = names, classes, text

    def settle(self, constants: list[tuple[str, Any]]) -> None:
        found = True
        while found:  # one constant may be built from another declared later in the walk
            found = False
            for name in {n for n, _ in constants} - self.names.fixed_fields:
                if all(v is not None and self.plain(v) for n, v in constants if n == name):
                    self.names.fixed_fields.add(name)
                    found = True

    def plain(self, node: Any) -> bool:
        if node.type.endswith("_literal") or node.type in {"true", "false"}:
            return True
        if node.type == "identifier":
            return self.text(node) in self.names.fixed_fields
        if node.type == "field_access":
            owner = self.text(node.child_by_field_name("object"))
            own = (
                owner in self.classes
                and self.text(node.child_by_field_name("field")) in self.names.fixed_fields
            )
            return own or self._library(owner)
        if node.type == "cast_expression":
            return self.plain(node.child_by_field_name("value"))
        if node.type in _OPERATIONS:
            return all(self.plain(c) for c in node.named_children)
        if node.type == "method_invocation":
            return self._plain_call(node)
        return False

    def _plain_call(self, node: Any) -> bool:
        obj = node.child_by_field_name("object")
        name = self.text(node.child_by_field_name("name"))
        arguments = node.child_by_field_name("arguments").named_children
        if obj is None or not all(self.plain(a) for a in arguments):
            return False
        owner = self.text(obj)
        if self._library(owner):
            kind = simple_type(owner)
            return name in jdk.STATIC_CALLS.get(kind, ()) or (kind == "System" and name in _CONFIGURATION)
        return name in jdk.INSTANCE_CALLS and self.plain(obj)

    def _library(self, written: str) -> bool:
        name = simple_type(written)
        packages = jdk.LIBRARY_PACKAGES.get(name)
        if packages is None or name in self.classes:
            return False
        return (
            written.startswith(packages)
            if "." in written
            else self.names.imports.get(name, packages[0]).startswith(packages)
        )


__all__ = ["FileNames", "index_names"]
