"""Find a Python view/handler from its registration line (Flask, FastAPI, Django/DRF)."""

from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass, field

from ..routes.files import RepoFiles
from .model import CodeSpan, Handler

_Def = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef


@dataclass
class PyModules:
    """Parsed-file cache plus import resolution over a ``RepoFiles`` view."""

    repo: RepoFiles
    trees: dict[str, ast.Module | None] = field(default_factory=dict)

    def tree(self, rel: str) -> ast.Module | None:
        if rel not in self.trees:
            try:
                self.trees[rel] = ast.parse(self.repo.read(rel))
            except (SyntaxError, ValueError):
                self.trees[rel] = None
        return self.trees[rel]

    def module_file(self, from_rel: str, module: str, level: int) -> str | None:
        parts = [p for p in module.split(".") if p]
        if level:
            base = posixpath.dirname(from_rel)
            for _ in range(level - 1):
                base = posixpath.dirname(base)
            roots = [base]
        else:
            roots = [""]
        for root in roots:
            stem = posixpath.join(root, *parts) if parts else root
            for cand in (stem + ".py", posixpath.join(stem, "__init__.py")):
                if self.repo.has(cand):
                    return cand
        if not level and parts:
            tail = "/".join(parts)
            for f in self.repo.list((".py",)):
                if f.endswith("/" + tail + ".py") or f.endswith("/" + tail + "/__init__.py"):
                    return f
        return None

    def span(self, rel: str, node: _Def) -> CodeSpan:
        start = min([node.lineno, *[d.lineno for d in node.decorator_list]])
        end = node.end_lineno or node.lineno
        raw = "\n".join(self.repo.read(rel).split("\n")[start - 1 : end])
        return CodeSpan(rel, start, _blank_comments(raw), raw)


def _blank_comments(src: str) -> str:
    out = []
    for ln in src.split("\n"):
        stripped = ln.lstrip()
        out.append("" if stripped.startswith("#") else ln)
    return "\n".join(out)


def _top_level(tree: ast.Module, name: str) -> _Def | None:
    for node in ast.walk(tree):
        if isinstance(node, _Def) and node.name == name:
            return node
    return None


def _refs(call: ast.Call) -> list[tuple[str | None, str]]:
    """(qualifier, name) for every view-ish argument of a registration call."""
    out: list[tuple[str | None, str]] = []
    nodes: list[ast.AST] = [*call.args, *[k.value for k in call.keywords]]
    for node in nodes:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
                out.append((sub.value.id, sub.attr))
            elif isinstance(sub, ast.Name):
                out.append((None, sub.id))
    return out


def _resolve_ref(mods: PyModules, rel: str, tree: ast.Module, qual: str | None, name: str) -> tuple[str, _Def] | None:
    local = _top_level(tree, name) if qual is None else None
    if local is not None:
        return rel, local
    imports: dict[str, tuple[str, int, str | None]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for a in node.names:
                imports[a.asname or a.name] = (node.module or "", node.level, a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                imports[a.asname or a.name.split(".")[0]] = (a.name, 0, None)
    if qual is not None and qual in imports:
        module, level, imported = imports[qual]
        dotted = f"{module}.{imported}" if imported else module
        target = mods.module_file(rel, dotted, level) or mods.module_file(rel, module, level)
    elif qual is None and name in imports:
        module, level, imported = imports[name]
        target = mods.module_file(rel, module, level)
        name = imported or name
    else:
        return None
    sub = mods.tree(target) if target else None
    found = _top_level(sub, name) if sub is not None else None
    return (target, found) if target and found is not None else None


def _decorated_at(tree: ast.Module, line: int) -> _Def | None:
    for node in ast.walk(tree):
        hit = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and (
            node.lineno == line or any(d.lineno == line for d in node.decorator_list)
        )
        if hit:
            return node
    return None


def _call_at(tree: ast.Module, line: int) -> ast.Call | None:
    best = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.lineno == line and _plausible(node):
            best = best or node
    return best


def _plausible(call: ast.Call) -> bool:
    f = call.func
    leaf = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
    return leaf in {"path", "re_path", "url", "register", "add_url_rule", "add_resource", "add_route", "route"}


def file_level_spans(mods: PyModules, rel: str) -> list[CodeSpan]:
    """``before_request`` hooks, which gate every route in a Flask app/blueprint."""
    tree = mods.tree(rel)
    if tree is None:
        return []
    out = []
    for node in ast.walk(tree):
        hooked = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and any(
            "before_" in ast.unparse(d) and "request" in ast.unparse(d) for d in node.decorator_list
        )
        if hooked:
            out.append(mods.span(rel, node))
    return out


def locate_py(mods: PyModules, rel: str, line: int) -> Handler | None:
    tree = mods.tree(rel)
    if tree is None:
        return None
    fn = _decorated_at(tree, line)
    if fn is not None:
        return Handler(rel, line, (mods.span(rel, fn),))
    call = _call_at(tree, line)
    if call is None:
        return None
    src = ast.unparse(call).replace("\n", " ")
    wrapper = CodeSpan(rel, line, src, src)
    spans = [wrapper]
    for qual, name in _refs(call):
        hit = _resolve_ref(mods, rel, tree, qual, name)
        if hit is not None:
            spans.append(mods.span(*hit))
            return Handler(rel, line, tuple(spans))
    return None
