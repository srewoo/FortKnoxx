"""Checkout-wide scan for names that are rebound from somewhere else.

``mod.f = x``, ``global X``, ``setattr(mod, "f", x)`` and friends. It over-
approximates on purpose: any attribute store (other than ``self``/``cls``)
disqualifies that name everywhere. Writes too dynamic to name set ``blind``.
"""

from __future__ import annotations

import re
from typing import Any

from .python_module import scope_of, text, walk

_BLIND = re.compile(
    rb"sys\.modules\s*\[[^\]\n]*\]\s*=(?!=)|(?<!self)(?<!cls)\.__dict__\s*(?:\[[^\]\n]*\]\s*=(?!=)|\.update)"
    rb"|\bvars\([^)\n]+\)\s*(?:\[[^\]\n]*\]\s*=(?!=)|\.update)|\.__(?:code|defaults|kwdefaults)__\s*="
    rb"|(?<=\w)(?<!self)(?<!object)\.__setattr__\s*\("
)
# A computed ``setattr`` in a file that fetches modules dynamically may hit any module.
_IMPORTER = re.compile(rb"import_module|__import__|sys\.modules")
# Fallback for files tree-sitter cannot parse (Python 2, templates).
_ATTR_STORE = re.compile(rb"\.(\w+)\s*(?:[-+*/%|&^@]{1,2})?=(?!=)|\.(\w+)\s*,")
_GLOBAL = re.compile(rb"^[ \t]*global[ \t]+([\w, \t]+)", re.M)
_SETATTR = re.compile(rb"\b(?:set|del)attr\s*\(")
_STORES = {"assignment", "augmented_assignment", "for_statement", "for_in_clause"}


def _attributes(node: Any):
    for cur in walk(node):
        if cur.type == "attribute" and text(cur.child_by_field_name("object")) not in {"self", "cls"}:
            yield text(cur.child_by_field_name("attribute"))


def _setattr(node: Any, modules: set[str]) -> tuple[str | None, bool]:
    """``(patched name, blind)`` for a ``setattr``/``delattr`` call."""
    args = node.child_by_field_name("arguments")
    values = [c for c in args.named_children if c.type != "comment"] if args else []
    if len(values) < 2:
        return None, True
    owner, name = values[0], values[1]
    if name.type == "string" and not any(c.type == "interpolation" for c in name.named_children):
        parts = [c for c in name.named_children if c.type == "string_content"]
        return "".join(text(c) for c in parts), len(parts) != 1
    head = text(owner).split(".")[0].split("(")[0].split("[")[0]
    return None, head in modules or head in {"sys", "importlib", "__import__"}


def _module_names(root: Any) -> set[str]:
    scope = scope_of(root)
    return {n for n, found in scope.bindings.items() if any(b.kind in {"import", "from"} for b in found)}


def scan_tree(root: Any, importer: bool) -> tuple[set[str], bool]:
    names: set[str] = set()
    blind = False
    modules: set[str] | None = None
    for node in walk(root):
        kind = node.type
        if kind in _STORES:
            names.update(_attributes(node.child_by_field_name("left")))
        elif kind in {"delete_statement", "as_pattern_target"}:
            names.update(_attributes(node))
        elif kind == "global_statement":
            names.update(text(c) for c in node.named_children)
        elif kind == "call" and text(node.child_by_field_name("function")) in {"setattr", "delattr"}:
            modules = _module_names(root) if modules is None else modules
            name, dynamic = _setattr(node, modules)
            blind = blind or dynamic or (name is None and importer)
            if name:
                names.add(name)
    return names, blind


def scan_source(source: bytes, root: Any) -> tuple[set[str], bool]:
    blind = bool(_BLIND.search(source))
    if not root.has_error:
        names, dynamic = scan_tree(root, bool(_IMPORTER.search(source)))
        return names, blind or dynamic
    names = {(a or b).decode() for a, b in _ATTR_STORE.findall(source)}
    for group in _GLOBAL.findall(source):
        names.update(n.strip() for n in group.decode().split(",") if n.strip())
    return names, blind or bool(_SETATTR.search(source))
