"""Cross-file helper resolution: relative ES imports and ``require`` only.

Never reads outside the checkout; bounded file count and size; anything that
cannot be resolved exactly is UNKNOWN.
"""

from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

from .js_index import FileIndex
from .js_scope import unwrap

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 512 * 1024
_MAX_FILES = 200
SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")


@lru_cache(maxsize=4)
def _parser(flavour: str):
    from tree_sitter import Language, Parser

    if flavour == "js":
        import tree_sitter_javascript as tsj

        return Parser(Language(tsj.language()))
    import tree_sitter_typescript as tst

    language = tst.language_typescript() if flavour == "ts" else tst.language_tsx()
    return Parser(Language(language))


@lru_cache(maxsize=32)
def parse_file(source: bytes, suffix: str) -> FileIndex | None:
    """Scope index for ``source``, or ``None`` when it does not parse cleanly."""
    flavour = "js" if suffix in {".js", ".jsx", ".mjs", ".cjs"} else "ts"
    if suffix not in SUFFIXES or suffix == ".tsx":
        flavour = "tsx"
    root = _parser(flavour).parse(source).root_node
    return None if root.has_error else FileIndex(source, root)


class JsProject:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._files: dict[Path, FileIndex | None] = {}

    def resolve(self, from_path: str, spec: str) -> Path | None:
        if not spec.startswith((".",)):
            return None
        base = Path(from_path).resolve().parent / spec
        candidates = [base, *(base.with_name(base.name + s) for s in SUFFIXES)]
        if base.suffix in {".js", ".jsx"}:  # TS sources imported by their emitted name
            candidates += [base.with_suffix(".ts"), base.with_suffix(".tsx")]
        candidates += [base / f"index{s}" for s in SUFFIXES]
        found = [p.resolve() for p in candidates if p.is_file() and p.suffix in SUFFIXES]
        found = [p for p in found if p.is_relative_to(self.root)]
        return found[0] if len(set(found)) == 1 else None  # ambiguous -> unknown

    def index(self, path: Path) -> FileIndex | None:
        if path not in self._files:
            if len(self._files) >= _MAX_FILES:
                return None
            try:
                data = path.read_bytes() if path.stat().st_size <= MAX_FILE_BYTES else None
                self._files[path] = None if data is None else parse_file(data, path.suffix.lower())
            except OSError:
                logger.warning("could not read imported module %s", path.name)
                self._files[path] = None
        return self._files[path]


def exported_node(index: FileIndex, name: str) -> Any:
    """The expression/function exported as ``name`` (``"default"``), else ``None``."""
    found: list[Any] = []
    for stmt in index.root.named_children:
        if stmt.type == "export_statement":
            found += _from_export(index, stmt, name)
        elif stmt.type == "expression_statement" and stmt.named_children:
            found += _from_commonjs(index, stmt.named_children[0], name)
    return found[0] if len(found) == 1 else None


def _local(index: FileIndex, ident: str) -> list[Any]:
    binding = index.tables.get(index.root.id, {}).get(ident)
    if binding is None or binding.writes or len(binding.defs) != 1 or binding.defs[0].path:
        return []
    node = binding.defs[0].node
    return [node] if node is not None else []


def _from_export(index: FileIndex, stmt: Any, name: str) -> list[Any]:
    default = any(c.type == "default" for c in stmt.children)
    decl = stmt.child_by_field_name("declaration")
    value = stmt.child_by_field_name("value")
    if default and name == "default":
        node = unwrap(decl or value)
        if node is not None and node.type == "identifier":
            return _local(index, index.text(node))
        return [node] if node is not None else []
    if decl is not None and not default:
        if decl.type == "function_declaration":
            return [decl] if index.text(decl.child_by_field_name("name")) == name else []
        for child in decl.named_children:
            if child.type == "variable_declarator" and index.text(child.child_by_field_name("name")) == name:
                return _local(index, name)
    out: list[Any] = []
    for clause in (c for c in stmt.named_children if c.type == "export_clause"):
        for spec in clause.named_children:
            alias = spec.child_by_field_name("alias") or spec.child_by_field_name("name")
            if alias is not None and index.text(alias) == name:
                out += _local(index, index.text(spec.child_by_field_name("name")))
    return out


def _from_commonjs(index: FileIndex, node: Any, name: str) -> list[Any]:
    if node.type != "assignment_expression":
        return []
    left = index.text(node.child_by_field_name("left"))
    right = unwrap(node.child_by_field_name("right"))
    if left in {f"exports.{name}", f"module.exports.{name}"}:
        return _value(index, right)
    if left != "module.exports":
        return []
    if right.type != "object":
        return _value(index, right) if name == "default" else []
    for pair in right.named_children:
        if pair.type == "pair" and index.text(pair.child_by_field_name("key")) == name:
            return _value(index, pair.child_by_field_name("value"))
        if pair.type == "shorthand_property_identifier" and index.text(pair) == name:
            return _local(index, name)
    return []


def _value(index: FileIndex, node: Any) -> list[Any]:
    return _local(index, index.text(node)) if node.type == "identifier" else [node]
