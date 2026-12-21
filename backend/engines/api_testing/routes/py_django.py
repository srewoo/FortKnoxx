"""Django URLconfs: path / re_path / url, include() chains, DRF router.register."""

from __future__ import annotations

import ast
import re

from .guards import dedupe, is_guard_name
from .model import Route
from .paths import join_paths, normalise_template
from .pycommon import Edge, Key, PrefixGraph, PyFile, PyIndex, const_str, dotted

_PATH_FUNCS = {"path", "re_path", "url"}
_ROUTER_CLASSES = {"DefaultRouter", "SimpleRouter"}
_LIST_ACTIONS = ("GET", "POST")
_DETAIL_ACTIONS = ("GET", "PUT", "PATCH", "DELETE")


def regex_to_template(pattern: str) -> str:
    """Turn a ``re_path`` regex into a ``{name}`` template (best effort)."""
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "(":
            depth, j = 1, i + 1
            while j < len(pattern) and depth:
                depth += {"(": 1, ")": -1}.get(pattern[j], 0) if pattern[j - 1] != "\\" else 0
                j += 1
            named = re.match(r"\(\?P<(\w+)>", pattern[i:j])
            out.append("{%s}" % (named.group(1) if named else "param"))
            i = j
            continue
        if c == "\\" and i + 1 < len(pattern):
            out.append(pattern[i + 1])
            i += 2
            continue
        if c not in "^$":
            out.append(c)
        i += 1
    return re.sub(r"/\?$", "/", "".join(out))


def _call_leaf(call: ast.Call) -> str:
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


def _view_guards(node: ast.AST) -> list[str]:
    """Wrappers like ``login_required(views.x)`` around the view."""
    out: list[str] = []
    while isinstance(node, ast.Call) and node.args and _call_leaf(node) != "as_view":
        if is_guard_name(_call_leaf(node)):
            out.append(_call_leaf(node))
        node = node.args[0]
    return out


def _pattern(call: ast.Call, pf: PyFile) -> str | None:
    raw = const_str(call.args[0], pf.consts) if call.args else None
    if raw is None:
        return None
    return regex_to_template(raw) if _call_leaf(call) in {"re_path", "url"} else raw


def _include_target(index: PyIndex, pf: PyFile, node: ast.AST, routers: dict[str, Key]) -> Key | None:
    if not (isinstance(node, ast.Call) and _call_leaf(node) == "include" and node.args):
        return None
    arg = node.args[0]
    if isinstance(arg, ast.Tuple) and arg.elts:
        arg = arg.elts[0]
    parts = dotted(arg)
    if parts and parts[-1] == "urls" and len(parts) == 2 and parts[0] in routers:
        return routers[parts[0]]
    text = const_str(arg, pf.consts)
    if text is not None:
        target = index.module_file(text, 0, pf.rel)
        return (target, "") if target else None
    ref = index.resolve_ref(pf, arg) if parts else None
    if ref is None and parts:
        target = index.module_file(".".join(parts), 0, pf.rel)
        return (target, "") if target else None
    return None


def _routers(pf: PyFile) -> dict[str, Key]:
    out: dict[str, Key] = {}
    for node in pf.tree.body:
        is_router = isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
        if is_router and _call_leaf(node.value) in _ROUTER_CLASSES and isinstance(node.targets[0], ast.Name):
            out[node.targets[0].id] = (pf.rel, "router:" + node.targets[0].id)
    return out


def _pattern_lists(pf: PyFile) -> list[ast.AST]:
    out: list[ast.AST] = []
    for node in ast.walk(pf.tree):
        if isinstance(node, ast.Assign | ast.AugAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(getattr(t, "id", "") == "urlpatterns" for t in targets):
                out.append(node.value)
    return out


def _elements(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.List | ast.Tuple):
        return list(node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _elements(node.left) + _elements(node.right)
    return [node]


def _viewset_guards(pf: PyFile, viewset: ast.AST) -> list[str]:
    name = getattr(viewset, "id", None)
    for cls in ast.walk(pf.tree):
        if isinstance(cls, ast.ClassDef) and cls.name == name:
            for stmt in cls.body:
                if isinstance(stmt, ast.Assign) and getattr(stmt.targets[0], "id", "") == "permission_classes":
                    return [ast.unparse(stmt).replace(" ", "")]
    return []


def extract(index: PyIndex) -> list[Route]:
    graph = PrefixGraph(override=False)
    leaves: list[tuple[Key, str, tuple[str, ...], PyFile, int, tuple[str, ...]]] = []
    for pf in index.files.values():
        routers = _routers(pf)
        for value in _pattern_lists(pf):
            _scan(index, pf, value, routers, graph, leaves)
        for node in ast.walk(pf.tree):
            if isinstance(node, ast.Call) and _call_leaf(node) == "register" and node.args:
                owner = dotted(node.func.value) if isinstance(node.func, ast.Attribute) else None
                prefix = const_str(node.args[0], pf.consts)
                if owner and owner[0] in routers and prefix is not None:
                    guards = tuple(_viewset_guards(pf, node.args[1])) if len(node.args) > 1 else ()
                    leaves.append((routers[owner[0]], prefix, guards, pf, node.lineno, ()))
    return _materialise(graph, leaves)


def _scan(
    index: PyIndex, pf: PyFile, value: ast.AST, routers: dict[str, Key], graph: PrefixGraph, leaves: list
) -> None:
    for elt in _elements(value):
        if isinstance(elt, ast.Attribute) and elt.attr == "urls" and dotted(elt.value) and dotted(elt.value)[0] in routers:
            graph.add_edge(Edge((pf.rel, ""), routers[dotted(elt.value)[0]], ""))  # type: ignore[index]
            continue
        if not (isinstance(elt, ast.Call) and _call_leaf(elt) in _PATH_FUNCS and len(elt.args) >= 2):
            continue
        pattern = _pattern(elt, pf)
        if pattern is None:
            continue
        child = _include_target(index, pf, elt.args[1], routers)
        if child:
            graph.add_edge(Edge((pf.rel, ""), child, pattern))
        else:
            leaves.append(((pf.rel, ""), pattern, tuple(_view_guards(elt.args[1])), pf, elt.lineno, ()))


def _templates(key: Key, prefix: str, pattern: str) -> list[tuple[str, tuple[str, ...]]]:
    base = join_paths(prefix, pattern)
    if not key[1].startswith("router:"):
        return [(base, ("ANY",))]
    listing = base.rstrip("/") + "/"
    return [(listing, _LIST_ACTIONS), (listing + "{pk}/", _DETAIL_ACTIONS)]


def _materialise(graph: PrefixGraph, leaves: list) -> list[Route]:
    routes: list[Route] = []
    for key, pattern, guards, pf, line, _ in leaves:
        for prefix, inherited in graph.chains(key):
            for template, methods in _templates(key, prefix, pattern):
                for m in methods:
                    all_guards = dedupe(list(inherited) + list(guards))
                    routes.append(Route(m, normalise_template(template), pf.rel, line, "django", all_guards))
    return routes
