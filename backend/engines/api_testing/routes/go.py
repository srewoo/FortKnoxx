"""Go Gin and Echo routes, including nested groups and group middleware."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .files import RepoFiles
from .guards import callee_name, dedupe, is_guard_name
from .model import Route
from .paths import join_paths, normalise_template
from .textscan import LineIndex, mask_comments, scan_call_args, string_value

_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "Any"}
_GROUP = re.compile(r"(\w+)\s*:?=\s*(\w+)\.Group\(")
_USE = re.compile(r"(\w+)\.Use\(")
_ROUTE = re.compile(r"(\w+)\.(GET|POST|PUT|DELETE|PATCH|Any|Handle)\(")


@dataclass
class _Group:
    parent: str
    prefix: str
    guards: list[str]


@dataclass
class _Ctx:
    groups: dict[str, _Group] = field(default_factory=dict)
    uses: list[tuple[str, int, list[str]]] = field(default_factory=list)  # (recv, offset, guards)


def _guard_names(args: list[str]) -> list[str]:
    return [n for n in (callee_name(a) for a in args) if n and is_guard_name(n)]


def _resolve(ctx: _Ctx, recv: str, offset: int, seen: frozenset[str] = frozenset()) -> tuple[str, list[str]]:
    guards = [g for r, off, gs in ctx.uses if r == recv and off < offset for g in gs]
    group = ctx.groups.get(recv)
    if not group or recv in seen:
        return "", guards
    prefix, inherited = _resolve(ctx, group.parent, offset, seen | {recv})
    return join_paths(prefix, group.prefix), inherited + group.guards + guards


def _build_ctx(text: str) -> _Ctx:
    ctx = _Ctx()
    for m in _GROUP.finditer(text):
        scanned = scan_call_args(text, m.end() - 1)
        path = string_value(scanned[0][0]) if scanned and scanned[0] else None
        if scanned and path is not None:
            ctx.groups[m.group(1)] = _Group(m.group(2), path, _guard_names(scanned[0][1:]))
    for m in _USE.finditer(text):
        scanned = scan_call_args(text, m.end() - 1)
        if scanned:
            ctx.uses.append((m.group(1), m.start(), _guard_names(scanned[0])))
    return ctx


def _route_guards(framework: str, args: list[str]) -> list[str]:
    # Gin: handlers in order, last one is the endpoint. Echo: handler first, middleware after.
    return _guard_names(args[1:] if framework == "echo" else args[:-1])


def _file_routes(rel: str, text: str) -> list[Route]:
    framework = "echo" if "labstack/echo" in text else "gin"
    masked = mask_comments(text)
    lines = LineIndex(text)
    ctx = _build_ctx(masked)
    routes: list[Route] = []
    for m in _ROUTE.finditer(masked):
        scanned = scan_call_args(masked, m.end() - 1)
        if not scanned or not scanned[0]:
            continue
        args = scanned[0]
        verb = m.group(2)
        if verb == "Handle":
            verb, args = (string_value(args[0]) or "").upper(), args[1:]
        path = string_value(args[0]) if args else None
        if path is None or not (path.startswith("/") or path == "") or verb.upper() not in {v.upper() for v in _VERBS}:
            continue
        prefix, inherited = _resolve(ctx, m.group(1), m.start())
        template = normalise_template(join_paths(prefix, path))
        guards = dedupe(inherited + _route_guards(framework, args))
        method = "ANY" if verb.upper() == "ANY" else verb.upper()
        routes.append(Route(method, template, rel, lines.line(m.start()), framework, guards))
    return routes


def extract(repo: RepoFiles) -> list[Route]:
    routes: list[Route] = []
    for rel in repo.list((".go",)):
        text = repo.read(rel)
        if "gin-gonic/gin" in text or "labstack/echo" in text:
            routes.extend(_file_routes(rel, text))
    return routes
