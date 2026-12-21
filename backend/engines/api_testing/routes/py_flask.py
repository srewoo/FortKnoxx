"""Flask routes (decorators, Blueprints with url_prefix, add_url_rule, Flask-RESTful)."""

from __future__ import annotations

import ast
from collections.abc import Iterator

from .guards import dedupe
from .model import Route
from .paths import join_paths, normalise_template
from .pycommon import Edge, Key, PrefixGraph, PyFile, PyIndex, const_str, guard_decorators, guard_text

_VERBS = {"get", "post", "put", "delete", "patch"}
_HTTP = ("get", "post", "put", "delete", "patch")


def _is_call(node: ast.AST, names: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    return leaf in names


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _methods(call: ast.Call) -> list[str]:
    node = _kw(call, "methods")
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        found = [e.value.upper() for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return found or ["GET"]
    return ["GET"]


def _containers(pf: PyFile, graph: PrefixGraph) -> None:
    for node in ast.walk(pf.tree):
        if isinstance(node, ast.Assign) and _is_call(node.value, {"Flask", "Blueprint"}):
            call = node.value
            prefix = const_str(_kw(call, "url_prefix"), pf.consts) or ""  # type: ignore[arg-type]
            for t in node.targets:
                if isinstance(t, ast.Name):
                    graph.own[(pf.rel, t.id)] = (prefix, ())


def _edges(index: PyIndex, pf: PyFile, graph: PrefixGraph) -> None:
    for node in ast.walk(pf.tree):
        if not (_is_call(node, {"register_blueprint"}) and isinstance(node, ast.Call) and node.args):
            continue
        parent = index.resolve_ref(pf, node.func.value) if isinstance(node.func, ast.Attribute) else None
        child = index.resolve_ref(pf, node.args[0])
        if parent and child:
            prefix = const_str(_kw(node, "url_prefix"), pf.consts)  # type: ignore[arg-type]
            graph.add_edge(Edge(parent, child, prefix))


def _function_routes(pf: PyFile) -> Iterator[tuple[Key, str, str, int, list[str]]]:
    for fn in ast.walk(pf.tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for deco in fn.decorator_list:
            if not (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)):
                continue
            attr = deco.func.attr
            recv = deco.func.value
            if attr not in _VERBS | {"route"} or not isinstance(recv, ast.Name) or not deco.args:
                continue
            path = const_str(deco.args[0], pf.consts)
            if path is None:
                continue
            methods = _methods(deco) if attr == "route" else [attr.upper()]
            guards = guard_decorators(fn, {id(deco)})
            for m in methods:
                yield (pf.rel, recv.id), m, path, deco.lineno, guards


def _rule_routes(pf: PyFile) -> Iterator[tuple[Key, str, str, int, list[str]]]:
    funcs = {n.name: n for n in ast.walk(pf.tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
    for node in ast.walk(pf.tree):
        if not (_is_call(node, {"add_url_rule"}) and isinstance(node, ast.Call) and node.args):
            continue
        recv = node.func.value if isinstance(node.func, ast.Attribute) else None
        path = const_str(node.args[0], pf.consts)
        if not isinstance(recv, ast.Name) or path is None:
            continue
        view = _kw(node, "view_func") or (node.args[2] if len(node.args) > 2 else None)
        fn = funcs.get(view.id) if isinstance(view, ast.Name) else None
        guards = guard_decorators(fn, set()) if fn else []
        for m in _methods(node):
            yield (pf.rel, recv.id), m, path, node.lineno, guards


def _restful_routes(pf: PyFile) -> Iterator[tuple[Key, str, str, int, list[str]]]:
    classes = {n.name: n for n in ast.walk(pf.tree) if isinstance(n, ast.ClassDef)}
    for node in ast.walk(pf.tree):
        if not (_is_call(node, {"add_resource"}) and isinstance(node, ast.Call) and len(node.args) >= 2):
            continue
        recv = node.func.value if isinstance(node.func, ast.Attribute) else None
        cls = classes.get(getattr(node.args[0], "id", ""))
        if not isinstance(recv, ast.Name):
            continue
        verbs = [f.name.upper() for f in cls.body if isinstance(f, ast.FunctionDef) and f.name in _HTTP] if cls else []
        guards = _method_decorators(cls) if cls else []
        for arg in node.args[1:]:
            path = const_str(arg, pf.consts)
            for m in verbs or ["ANY"]:
                if path is not None:
                    yield (pf.rel, recv.id), m, path, node.lineno, guards


def _method_decorators(cls: ast.ClassDef) -> list[str]:
    for stmt in cls.body:
        named = isinstance(stmt, ast.Assign) and any(getattr(t, "id", "") == "method_decorators" for t in stmt.targets)
        if named and isinstance(stmt.value, ast.List | ast.Tuple):  # type: ignore[attr-defined]
            return [guard_text(e) for e in stmt.value.elts]  # type: ignore[attr-defined]
    return []


def extract(index: PyIndex) -> list[Route]:
    graph = PrefixGraph(override=True)
    for pf in index.files.values():
        _containers(pf, graph)
    for pf in index.files.values():
        _edges(index, pf, graph)
    routes: list[Route] = []
    for pf in index.files.values():
        found = [*_function_routes(pf), *_rule_routes(pf), *_restful_routes(pf)]
        for key, method, path, line, guards in found:
            if key not in graph.own and "flask" not in "".join(i.module for i in pf.imports.values()).lower():
                continue
            for prefix, inherited in graph.chains(key):
                template = normalise_template(join_paths(prefix, path))
                routes.append(Route(method, template, pf.rel, line, "flask", dedupe(list(inherited) + guards)))
    return routes
