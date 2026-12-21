"""Rails ``config/routes.rb``: verbs, resources, namespace/scope, member/collection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .files import RepoFiles
from .guards import dedupe
from .model import Route
from .paths import join_paths, normalise_template
from .textscan import mask_comments

_VERB = re.compile(r"^(get|post|put|patch|delete)\s*\(?\s*(['\"]?)([^\s'\",)]+)\2(.*)$")
_MATCH = re.compile(r"^match\s*\(?\s*['\"]([^'\"]+)['\"](.*)$")
_RESOURCES = re.compile(r"^(resources|resource)\s*\(?\s*((?::\w+\s*,\s*)*:\w+)(.*)$")
_SCOPE = re.compile(r"^(namespace|scope)\b\s*\(?\s*(.*)$")
_MOUNT = re.compile(r"^mount\s+[\w:]+\s*(?:=>|,\s*at:)\s*['\"]([^'\"]+)['\"]")
_NESTED = re.compile(r"^(member|collection)\b")
_AUTH = re.compile(r"^(authenticate|authenticated)\b\s*\(?\s*(:\w+)?")
_OPENS = re.compile(r"\bdo\s*(\|[^|]*\|)?\s*$|^(if|unless)\b")
_ACTIONS = {
    "index": ("GET", ""), "create": ("POST", ""), "new": ("GET", "/new"),
    "show": ("GET", "/{id}"), "edit": ("GET", "/{id}/edit"),
    "update": ("PATCH", "/{id}"), "destroy": ("DELETE", "/{id}"),
}


@dataclass
class _Frame:
    kind: str  # namespace | resource | member | collection | neutral
    prefix: str = ""
    segment: str = ""  # resource only: its own path segment
    plural: bool = True
    guards: list[str] = field(default_factory=list)


def singular(word: str) -> str:
    if word.endswith("ies"):
        return word[:-3] + "y"
    if word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def _option_list(opts: str, key: str) -> list[str] | None:
    m = re.search(rf"{key}:\s*(\[[^\]]*\]|:\w+)", opts)
    return re.findall(r"\w+", m.group(1)) if m else None


def _actions(plural: bool, opts: str) -> list[str]:
    names = [a for a in _ACTIONS if plural or a != "index"]
    only, skip = _option_list(opts, "only"), _option_list(opts, "except")
    if only is not None:
        names = [a for a in names if a in only]
    if skip is not None:
        names = [a for a in names if a not in skip]
    return names


def _scope_path(kind: str, args: str) -> str:
    m = re.match(r":(\w+)", args)
    if kind == "namespace" and m:
        return "/" + m.group(1)
    p = re.search(r"path:\s*['\"]([^'\"]+)['\"]", args) or re.match(r"['\"]([^'\"]+)['\"]", args)
    return "/" + p.group(1).strip("/") if p else ""


def _base(stack: list[_Frame], nested: str | None = None) -> str:
    """Absolute path for the current block; member/collection use the resource itself."""
    if nested and len(stack) >= 2 and stack[-2].kind == "resource":
        res = stack[-2]
        tail = res.segment + ("/{id}" if nested == "member" and res.plural else "")
        return join_paths(*[f.prefix for f in stack[:-2]], tail)
    return join_paths(*[f.prefix for f in stack])


def _emit(out: list[Route], rel: str, line: int, method: str, path: str, stack: list[_Frame]) -> None:
    template = normalise_template(re.sub(r"\(\.:format\)", "", path))
    guards = dedupe([g for f in stack for g in f.guards])
    out.append(Route(method, template, rel, line, "rails", guards))


def _verb_methods(opts: str) -> list[str]:
    via = re.search(r"via:\s*(\[[^\]]*\]|:\w+)", opts)
    found = [v.upper() for v in re.findall(r"\w+", via.group(1))] if via else []
    return ["ANY" if v == "ALL" else v for v in found] or ["ANY"]


def _plain_path(stack: list[_Frame], raw: str, opts: str) -> str:
    on = re.search(r"on:\s*:(member|collection)", opts)
    top = stack[-1] if stack else None
    nested = top.kind if top and top.kind in {"member", "collection"} else None
    if on and stack and stack[-1].kind == "resource":
        res = stack[-1]
        return join_paths(*[f.prefix for f in stack[:-1]], res.segment + ("/{id}" if on.group(1) == "member" and res.plural else ""), raw)
    return join_paths(_base(stack, nested), raw)


def _resources(m: re.Match[str], n: int, stack: list[_Frame], out: list[Route], rel: str, opens: bool) -> _Frame | None:
    plural = m.group(1) == "resources"
    opts = m.group(3)
    custom = re.search(r"path:\s*['\"]([^'\"]+)['\"]", opts)
    frame: _Frame | None = None
    for name in re.findall(r":(\w+)", m.group(2)):
        segment = "/" + (custom.group(1) if custom else name).strip("/")
        base = join_paths(*[f.prefix for f in stack], segment)
        for action in _actions(plural, opts):
            method, suffix = _ACTIONS[action]
            path = base + (suffix if plural else suffix.replace("/{id}", ""))
            for verb in ([method, "PUT"] if action == "update" else [method]):
                _emit(out, rel, n, verb, path, stack)
        nest = segment + (f"/{{{singular(name)}_id}}" if plural else "")
        frame = _Frame("resource", nest, segment, plural)
    return frame if opens else None


def _handle(line: str, n: int, stack: list[_Frame], out: list[Route], rel: str) -> _Frame | None:
    """Process one statement; return the frame it opens (if it ends in ``do``)."""
    opens = bool(_OPENS.search(line))
    if m := _RESOURCES.match(line):
        return _resources(m, n, stack, out, rel, opens)
    if m := _SCOPE.match(line):
        return _Frame("namespace", _scope_path(m.group(1), m.group(2))) if opens else None
    if m := _MOUNT.match(line):
        _emit(out, rel, n, "ANY", join_paths(_base(stack), m.group(1)), stack)
    elif m := _MATCH.match(line):
        for method in _verb_methods(m.group(2)):
            _emit(out, rel, n, method, _plain_path(stack, m.group(1), m.group(2)), stack)
    elif m := _VERB.match(line):
        raw = m.group(3) if m.group(2) else m.group(3).lstrip(":")  # `get :preview` is a name
        _emit(out, rel, n, m.group(1).upper(), _plain_path(stack, raw, m.group(4)), stack)
    elif line.startswith("root"):
        _emit(out, rel, n, "GET", _base(stack), stack)
    elif m := _NESTED.match(line):
        return _Frame(m.group(1)) if opens else None
    elif m := _AUTH.match(line):
        return _Frame("neutral", guards=[f"{m.group(1)}({m.group(2) or ''})"]) if opens else None
    return _Frame("neutral") if opens else None


def parse_routes(rel: str, text: str) -> list[Route]:
    out: list[Route] = []
    stack: list[_Frame] = []
    for n, raw in enumerate(mask_comments(text, ("#",), None).splitlines(), start=1):
        line = raw.strip()
        if line == "end":
            if stack:
                stack.pop()
        elif line:
            frame = _handle(line, n, stack, out, rel)
            if frame is not None:
                stack.append(frame)
    return out


def extract(repo: RepoFiles) -> list[Route]:
    routes: list[Route] = []
    for rel in repo.list((".rb",)):
        if re.search(r"(^|/)config/routes(/[^/]+)?\.rb$", rel):
            routes.extend(parse_routes(rel, repo.read(rel)))
    return routes
