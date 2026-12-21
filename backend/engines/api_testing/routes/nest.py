"""NestJS controllers: @Controller + @Get/@Post/... with @UseGuards."""

from __future__ import annotations

import re

from .annotations import Block, Deco, scan_blocks
from .files import RepoFiles
from .guards import dedupe
from .js_paths import JsScope, path_values
from .model import Route
from .paths import join_paths, normalise_template
from .textscan import LineIndex, mask_comments, split_top_level

_VERBS = {"Get": "GET", "Post": "POST", "Put": "PUT", "Delete": "DELETE", "Patch": "PATCH", "All": "ANY"}
_GUARD_DECOS = frozenset(
    {
        "UseGuards", "Roles", "Public", "Auth", "Permissions", "RequirePermissions", "Scopes",
        "SkipAuth", "AllowAnonymous", "IsPublic", "Authorized", "AuthRoles", "RolesAllowed",
    }
)
_GLOBAL_PREFIX = re.compile(r"setGlobalPrefix\(\s*['\"`]([^'\"`]*)['\"`]")


def _decorator_paths(args: str | None, scope: JsScope) -> list[str]:
    if not args or not args.strip():
        return [""]
    first = split_top_level(args, ",")[0]
    if first.startswith("{"):
        m = re.search(r"\bpath\s*:\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`])", first)
        return (path_values(m.group(1), scope) if m else None) or [""]
    return path_values(first, scope) or [""]


def _guards(block: Block) -> list[str]:
    return [d.render() for d in block.decos if d.name in _GUARD_DECOS]


def _routes_for_file(rel: str, text: str, global_prefix: str) -> list[Route]:
    masked = mask_comments(text)
    lines = LineIndex(text)
    scope = JsScope(masked)
    routes: list[Route] = []
    current: tuple[list[str], list[str]] | None = None
    for block in scan_blocks(masked):
        if block.depth == 0:
            ctrl = block.find("Controller")
            current = (_decorator_paths(ctrl.args, scope), _guards(block)) if ctrl else None
        elif block.depth == 1 and current:
            routes.extend(_method_routes(rel, block, current, lines, scope, global_prefix))
    return routes


def _method_routes(
    rel: str,
    block: Block,
    current: tuple[list[str], list[str]],
    lines: LineIndex,
    scope: JsScope,
    global_prefix: str,
) -> list[Route]:
    prefixes, class_guards = current
    out: list[Route] = []
    for deco in block.decos:
        if deco.name not in _VERBS:
            continue
        guards = dedupe(class_guards + _guards(block))
        for prefix in prefixes:
            for sub in _decorator_paths(deco.args, scope):
                template = normalise_template(join_paths(global_prefix, prefix, sub))
                out.append(Route(_VERBS[deco.name], template, rel, lines.line(deco.pos), "nestjs", guards))
    return out


def extract(repo: RepoFiles) -> list[Route]:
    files = repo.list((".ts", ".js"))
    global_prefix = ""
    for rel in files:
        m = _GLOBAL_PREFIX.search(repo.read(rel))
        if m:
            global_prefix = m.group(1)
            break
    routes: list[Route] = []
    for rel in files:
        text = repo.read(rel)
        if "@Controller" in text:
            routes.extend(_routes_for_file(rel, text, global_prefix))
    return routes


__all__ = ["Deco", "extract"]
