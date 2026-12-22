"""Small helpers over the tree-sitter-go syntax tree."""

from __future__ import annotations

from typing import Any

_OPERAND_HOLDERS = frozenset(
    {"selector_expression", "index_expression", "slice_expression", "unary_expression"}
)


def walk(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(cur.named_children)


def text(node: Any) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def named(node: Any) -> list[Any]:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def field(node: Any, name: str) -> Any:
    return node.child_by_field_name(name)


def expressions(node: Any) -> list[Any]:
    """Items of an ``expression_list`` (or the single expression itself)."""
    if node is None:
        return []
    return named(node) if node.type == "expression_list" else [node]


def root_name(node: Any) -> str | None:
    """Variable ultimately written by ``x.f``, ``x[i]``, ``*x``, ``&x``."""
    while node is not None:
        if node.type == "identifier":
            return text(node)
        if node.type in _OPERAND_HOLDERS:
            node = field(node, "operand")
        elif node.type in {"parenthesized_expression", "type_assertion_expression"}:
            node = field(node, "operand") or (named(node)[0] if named(node) else None)
        else:
            return None
    return None


def defines(node: Any) -> bool:
    """True for ``:=`` forms of range clauses and receive statements."""
    return any(c.type == ":=" for c in node.children)


def string_value(node: Any) -> str | None:
    """Exact value of a string literal, or ``None`` when escapes obscure it."""
    if node.type == "raw_string_literal":
        return text(node)[1:-1]
    if node.type == "interpreted_string_literal" and "\\" not in text(node):
        return text(node)[1:-1]
    return None


def import_alias(path: str) -> str:
    parts = path.split("/")
    name = parts[-1]
    if len(parts) > 1 and name[:1] == "v" and name[1:].isdigit():
        name = parts[-2]
    if name.startswith("go-"):
        name = name[3:]
    return name.split(".")[0]


def imports_of(root: Any) -> tuple[dict[str, str], bool]:
    """``alias -> import path`` and whether the file has a dot import."""
    out: dict[str, str] = {}
    dot = False
    for node in walk(root):
        if node.type != "import_spec":
            continue
        path = text(field(node, "path"))[1:-1]
        alias = field(node, "name")
        if alias is not None and alias.type == "dot":
            dot = True
        elif alias is None or alias.type != "blank_identifier":
            out[text(alias) if alias is not None else import_alias(path)] = path
    return out, dot
