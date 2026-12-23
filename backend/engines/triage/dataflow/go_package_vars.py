"""Proving that a package-level name can never hold attacker data.

A ``const`` always qualifies. A ``var`` qualifies only if it is unexported,
initialised from literals, and no file of the package does anything to it that
could change it.
"""

from __future__ import annotations

from typing import Any

from .go_nodes import field, named, string_value, text, walk
from .go_scope import written_names

_LITERALS = frozenset(
    {
        "interpreted_string_literal",
        "raw_string_literal",
        "int_literal",
        "float_literal",
        "rune_literal",
        "true",
        "false",
        "nil",
    }
)


def is_constant_name(roots: list[tuple[str, Any]], name: str) -> bool:
    specs = [
        (node.type, spec)
        for _, root in roots
        for node in named(root)
        if node.type in {"const_declaration", "var_declaration"}
        for spec in walk(node)
        if spec.type in {"const_spec", "var_spec"}
        and name in [text(n) for n in spec.children_by_field_name("name")]
    ]
    if len(specs) != 1:
        return False
    kind, spec = specs[0]
    if kind == "const_declaration":
        return True
    value = field(spec, "value")
    if name[:1].isupper() or value is None or len(named(value)) != 1:
        return False
    initial = named(value)[0]
    if initial.type in _LITERALS:
        return not any(name in written_names(root) for _, root in roots)
    return _literal_table(initial) and all(_only_read(root, name, spec) for _, root in roots)


def constant_text(roots: list[tuple[str, Any]], name: str) -> str | None:
    """Value of a package-level string constant."""
    if not is_constant_name(roots, name):
        return None
    for spec in (n for _, root in roots for top in named(root) for n in walk(top)):
        if spec.type in {"const_spec", "var_spec"} and [
            text(n) for n in spec.children_by_field_name("name")
        ] == [name]:
            value = named(field(spec, "value"))
            return string_value(value[0]) if len(value) == 1 else None
    return None


def _literal_table(node: Any) -> bool:
    """A slice or map literal whose keys and values are all plain literals."""
    if node.type != "composite_literal":
        return False
    body = field(node, "body")
    stack = named(body)
    while stack:
        cur = stack.pop()
        if cur.type in {"keyed_element", "literal_element"}:
            stack.extend(named(cur))
        elif cur.type not in _LITERALS:
            return False
    return True


def _only_read(root: Any, name: str, declaration: Any) -> bool:
    """Every mention indexes it, ranges over it or takes its length."""
    changed = written_names_by_assignment(root)
    for node in walk(root):
        if node.type != "identifier" or text(node) != name:
            continue
        parent = node.parent
        if parent.id == declaration.id:
            continue
        indexed = parent.type == "index_expression" and field(parent, "operand").id == node.id
        ranged = parent.type == "range_clause" and field(parent, "right").id == node.id
        measured = parent.type == "argument_list" and text(field(parent.parent, "function")) == "len"
        if not (indexed or ranged or measured) or (indexed and name in changed):
            return False
    return True


def written_names_by_assignment(root: Any) -> set[str]:
    """Roots of assignment/inc/address-of targets (method calls not included)."""
    out: set[str] = set()
    kinds = {"assignment_statement", "inc_statement", "dec_statement", "unary_expression"}
    for node in walk(root):
        if node.type in kinds and (node.type != "unary_expression" or node.children[0].type == "&"):
            out |= written_names(node)
    return out
