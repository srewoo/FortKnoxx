"""Shared Python-AST helpers: module index, import resolution, prefix graph."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .files import RepoFiles
from .guards import dedupe, is_guard_name
from .paths import join_paths

Key = tuple[str, str]  # (repo-relative file, variable / tag)


@dataclass
class Import:
    module: str
    level: int
    name: str | None  # None for ``import a.b``; the imported name for ``from a import b``


@dataclass
class PyFile:
    rel: str
    tree: ast.Module
    vars: set[str] = field(default_factory=set)
    consts: dict[str, str] = field(default_factory=dict)
    imports: dict[str, Import] = field(default_factory=dict)


def _collect(pf: PyFile) -> None:
    for node in pf.tree.body:
        if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            val = const_str(node.value, pf.consts)
            for t in targets:
                if isinstance(t, ast.Name) and val is not None:
                    pf.consts[t.id] = val
    for node in ast.walk(pf.tree):
        if isinstance(node, ast.Assign):
            pf.vars.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.Import):
            for a in node.names:
                pf.imports[a.asname or a.name.split(".")[0]] = Import(
                    a.name if a.asname else a.name.split(".")[0], 0, None
                )
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                pf.imports[a.asname or a.name] = Import(node.module or "", node.level, a.name)


def const_str(node: ast.AST | None, consts: dict[str, str]) -> str | None:
    """Evaluate simple string expressions (literals, +, f-strings, known names)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = const_str(node.left, consts), const_str(node.right, consts)
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.JoinedStr):
        out = ""
        for v in node.values:
            if isinstance(v, ast.Constant):
                out += str(v.value)
            elif isinstance(v, ast.FormattedValue):
                known = const_str(v.value, consts)
                out += known if known is not None else "{" + (ast.unparse(v.value).split(".")[-1] or "param") + "}"
        return out
    return None


def dotted(node: ast.AST) -> list[str] | None:
    """``a.b.c`` as ``['a', 'b', 'c']`` for Name/Attribute chains."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return parts[::-1]
    return None


def guard_text(node: ast.AST) -> str:
    """``login_required`` / ``roles_required('admin')`` (empty call parens dropped)."""
    if isinstance(node, ast.Call) and not node.args and not node.keywords:
        node = node.func
    return ast.unparse(node)


def guard_decorators(fn: ast.FunctionDef | ast.AsyncFunctionDef, skip: set[int]) -> list[str]:
    out: list[str] = []
    for deco in fn.decorator_list:
        if id(deco) in skip:
            continue
        target = deco.func if isinstance(deco, ast.Call) else deco
        name = ".".join(dotted(target) or [])
        if name and is_guard_name(name):
            out.append(guard_text(deco))
    return out


class PyIndex:
    """Every parsed ``.py`` file plus dotted-module resolution."""

    def __init__(self, repo: RepoFiles) -> None:
        self.files: dict[str, PyFile] = {}
        self._modules: dict[str, str] = {}
        for rel in repo.list((".py",)):
            try:
                tree = ast.parse(repo.read(rel))
            except (SyntaxError, ValueError):
                continue
            pf = PyFile(rel, tree)
            _collect(pf)
            self.files[rel] = pf
            self._register(rel)

    def _register(self, rel: str) -> None:
        parts = list(PurePosixPath(rel).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            key = ".".join(parts[i:])
            prev = self._modules.get(key)
            if key and (prev is None or len(rel) < len(prev)):
                self._modules[key] = rel

    def module_file(self, module: str, level: int, from_rel: str) -> str | None:
        if level:
            base = PurePosixPath(from_rel).parent
            for _ in range(level - 1):
                base = base.parent
            stem = "/".join([str(base), *module.split(".")]) if module else str(base)
            stem = stem.removeprefix("./")
            for cand in (f"{stem}.py", f"{stem}/__init__.py"):
                if cand in self.files:
                    return cand
            return None
        return self._modules.get(module)

    def resolve_ref(self, pf: PyFile, node: ast.AST) -> Key | None:
        """Map ``router`` / ``users.router`` / ``pkg.users.router`` to (file, var)."""
        parts = dotted(node)
        if not parts:
            return None
        imp = pf.imports.get(parts[0])
        if len(parts) == 1:
            if parts[0] in pf.vars:
                return (pf.rel, parts[0])
            if imp and imp.name:
                target = self.module_file(imp.module, imp.level, pf.rel)
                if target and imp.name in self.files[target].vars:
                    return (target, imp.name)
            return None
        if imp is None:
            return None
        base = [imp.module, imp.name] if imp.name else [imp.module]
        module = ".".join([b for b in base if b] + parts[1:-1])
        target = self.module_file(module, imp.level, pf.rel)
        return (target, parts[-1]) if target else None


@dataclass(frozen=True)
class Edge:
    parent: Key
    child: Key
    prefix: str | None
    guards: tuple[str, ...] = ()


class PrefixGraph:
    """Container -> container mounts; resolves every full prefix of a node."""

    def __init__(self, override: bool) -> None:
        self.override = override  # Flask: register-time prefix replaces the blueprint's own
        self.own: dict[Key, tuple[str, tuple[str, ...]]] = {}
        self.inbound: dict[Key, list[Edge]] = {}

    def add_edge(self, edge: Edge) -> None:
        self.inbound.setdefault(edge.child, []).append(edge)

    def chains(self, key: Key, seen: frozenset[Key] = frozenset()) -> list[tuple[str, tuple[str, ...]]]:
        own_prefix, own_guards = self.own.get(key, ("", ()))
        edges = [e for e in self.inbound.get(key, []) if e.parent not in seen]
        if not edges:
            return [(own_prefix, own_guards)]
        out: list[tuple[str, tuple[str, ...]]] = []
        for e in edges:
            use_own = own_prefix if not (self.override and e.prefix is not None) else ""
            for pp, pg in self.chains(e.parent, seen | {key}):
                out.append((join_paths(pp, e.prefix or "", use_own), dedupe(pg + e.guards + own_guards)))
        return out
