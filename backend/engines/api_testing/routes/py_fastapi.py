"""FastAPI routes (APIRouter prefix=, include_router(prefix=), dotted imports, Depends)."""

from __future__ import annotations

import ast
from collections.abc import Iterator

from .guards import dedupe
from .model import Route
from .paths import join_paths, normalise_template
from .pycommon import Edge, Key, PrefixGraph, PyFile, PyIndex, const_str, guard_decorators

_VERBS = {"get", "post", "put", "delete", "patch", "api_route"}


def _call_leaf(call: ast.Call) -> str:
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _depends(node: ast.AST | None) -> list[str]:
    """Every ``Depends(...)`` / ``Security(...)`` call under ``node``."""
    if node is None:
        return []
    return [
        ast.unparse(n)
        for n in ast.walk(node)
        if isinstance(n, ast.Call) and _call_leaf(n) in {"Depends", "Security"}
    ]


def _containers(pf: PyFile, graph: PrefixGraph) -> None:
    for node in ast.walk(pf.tree):
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)):
            continue
        if _call_leaf(node.value) not in {"FastAPI", "APIRouter"}:
            continue
        prefix = const_str(_kw(node.value, "prefix"), pf.consts) or ""
        deps = tuple(_depends(_kw(node.value, "dependencies")))
        for t in node.targets:
            if isinstance(t, ast.Name):
                graph.own[(pf.rel, t.id)] = (prefix, deps)


def _edges(index: PyIndex, pf: PyFile, graph: PrefixGraph) -> None:
    for node in ast.walk(pf.tree):
        if not (isinstance(node, ast.Call) and _call_leaf(node) == "include_router" and node.args):
            continue
        parent = index.resolve_ref(pf, node.func.value) if isinstance(node.func, ast.Attribute) else None
        child = index.resolve_ref(pf, node.args[0])
        if parent and child:
            prefix = const_str(_kw(node, "prefix"), pf.consts) or ""
            graph.add_edge(Edge(parent, child, prefix, tuple(_depends(_kw(node, "dependencies")))))


def _route_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.Call]:
    for deco in fn.decorator_list:
        if (
            isinstance(deco, ast.Call)
            and isinstance(deco.func, ast.Attribute)
            and deco.func.attr in _VERBS
            and isinstance(deco.func.value, ast.Name)
        ):
            yield deco


def _routes_in(pf: PyFile) -> Iterator[tuple[Key, str, str, int, list[str]]]:
    for fn in ast.walk(pf.tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        param_deps = _depends(fn.args)
        for deco in _route_decorator(fn):
            path_node = deco.args[0] if deco.args else _kw(deco, "path")
            path = const_str(path_node, pf.consts)
            if path is None:
                continue
            attr = deco.func.attr  # type: ignore[attr-defined]
            if attr == "api_route":
                methods_node = _kw(deco, "methods")
                elts = methods_node.elts if isinstance(methods_node, ast.List | ast.Tuple) else []
                methods = [e.value.upper() for e in elts if isinstance(e, ast.Constant)] or ["ANY"]
            else:
                methods = [attr.upper()]
            guards = _depends(_kw(deco, "dependencies")) + param_deps + guard_decorators(fn, {id(deco)})
            for m in methods:
                yield (pf.rel, deco.func.value.id), m, path, deco.lineno, guards  # type: ignore[attr-defined]


def extract(index: PyIndex) -> list[Route]:
    graph = PrefixGraph(override=False)
    for pf in index.files.values():
        _containers(pf, graph)
    for pf in index.files.values():
        _edges(index, pf, graph)
    routes: list[Route] = []
    for pf in index.files.values():
        for key, method, path, line, guards in _routes_in(pf):
            if key not in graph.own and not any("fastapi" in i.module.lower() for i in pf.imports.values()):
                continue
            for prefix, inherited in graph.chains(key):
                template = normalise_template(join_paths(prefix, path))
                routes.append(Route(method, template, pf.rel, line, "fastapi", dedupe(list(inherited) + guards)))
    return routes
