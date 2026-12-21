"""Spring MVC: @RequestMapping on the class plus @GetMapping & co. on methods."""

from __future__ import annotations

import itertools
import re

from .annotations import Block, Deco, scan_blocks
from .files import RepoFiles
from .guards import dedupe
from .model import Route
from .paths import join_paths, normalise_template
from .textscan import LineIndex, mask_comments, split_top_level

_MAPPINGS = {
    "GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT",
    "DeleteMapping": "DELETE", "PatchMapping": "PATCH", "RequestMapping": None,
}
_GUARD_ANNOTATIONS = frozenset(
    {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll"}
)
_CONST = re.compile(r"(?:static\s+final\s+String|const\s+val|val)\s+(\w+)\s*(?::\s*String)?\s*=\s*\"([^\"]*)\"")
_NAMED = re.compile(r"^(\w+)\s*=\s*(.*)$", re.DOTALL)


def _expr_values(expr: str, consts: dict[str, str]) -> list[str]:
    pieces: list[list[str]] = []
    for part in split_top_level(expr, "+"):
        lit = re.fullmatch(r"\"([^\"]*)\"", part.strip())
        if lit:
            pieces.append([lit.group(1)])
        else:
            leaf = part.strip().split(".")[-1]
            pieces.append([consts.get(leaf, "{" + leaf + "}")])
    return ["".join(c) for c in itertools.product(*pieces)]


def mapping_paths(args: str | None, consts: dict[str, str]) -> list[str]:
    """Paths declared in a mapping annotation (``value=`` / ``path=`` / positional)."""
    if not args or not args.strip():
        return [""]
    chosen = None
    for arg in split_top_level(args, ","):
        m = _NAMED.match(arg)
        if m and m.group(1) in {"value", "path"}:
            chosen = m.group(2)
        elif not m and chosen is None and arg.strip():
            chosen = arg
    if chosen is None:
        return [""]
    body = chosen.strip().strip("{}[]")
    out: list[str] = []
    for item in split_top_level(body, ","):
        out.extend(_expr_values(item, consts))
    return out or [""]


def _verbs(deco: Deco) -> list[str]:
    fixed = _MAPPINGS[deco.name]
    if fixed:
        return [fixed]
    found = re.findall(r"RequestMethod\.(\w+)", deco.args or "")
    return [m.upper() for m in found] or ["ANY"]


def _guards(block: Block) -> list[str]:
    return [d.render() for d in block.decos if d.name in _GUARD_ANNOTATIONS]


def _file_routes(rel: str, text: str, consts: dict[str, str]) -> list[Route]:
    masked = mask_comments(text)
    lines = LineIndex(text)
    routes: list[Route] = []
    current: tuple[list[str], list[str]] | None = None
    for block in scan_blocks(masked):
        if block.depth == 0:
            ctrl = block.find("RestController", "Controller", "RequestMapping")
            mapping = block.find("RequestMapping")
            current = (mapping_paths(mapping.args if mapping else None, consts), _guards(block)) if ctrl else None
        elif block.depth == 1 and current:
            for deco in block.decos:
                if deco.name in _MAPPINGS:
                    routes.extend(_method_routes(rel, deco, block, current, lines, consts))
    return routes


def _method_routes(
    rel: str, deco: Deco, block: Block, current: tuple[list[str], list[str]], lines: LineIndex, consts: dict[str, str]
) -> list[Route]:
    prefixes, class_guards = current
    guards = dedupe(class_guards + _guards(block))
    out = []
    for prefix in prefixes:
        for sub in mapping_paths(deco.args, consts):
            template = normalise_template(join_paths(prefix, sub))
            for verb in _verbs(deco):
                out.append(Route(verb, template, rel, lines.line(deco.pos), "spring", guards))
    return out


def extract(repo: RepoFiles) -> list[Route]:
    files = [rel for rel in repo.list((".java", ".kt")) if "Mapping" in repo.read(rel)]
    consts: dict[str, str] = {}
    for rel in repo.list((".java", ".kt")):
        consts.update(_CONST.findall(repo.read(rel)))
    routes: list[Route] = []
    for rel in files:
        routes.extend(_file_routes(rel, repo.read(rel), consts))
    return routes
