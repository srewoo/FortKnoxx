"""Per-file parsing for Express / Fastify route registrations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .guards import callee_name, dedupe, is_guard_name, middleware_guards
from .js_paths import JsScope, path_values
from .paths import normalise_template
from .textscan import LineIndex, mask_comments, scan_call_args, split_top_level, string_value

METHODS = "get|post|put|delete|patch|all"
PREFILTER = re.compile(rf"\.\s*(?:{METHODS}|route|use|register)\s*\(")
_ROOT_ASSIGN = re.compile(
    r"(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?"
    r"(?:express\s*\(|[Ff]astify\s*\(|new\s+Koa)"
)
_ROUTER_ASSIGN = re.compile(r"(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:new\s+)?(?:express\.)?Router\s*\(")
_IMPORT_DEFAULT = re.compile(r"import\s+(?:type\s+)?(\w+)\s*(?:,\s*\{[^}]*\})?\s*from\s*['\"](\.[^'\"]*)['\"]")
_IMPORT_STAR = re.compile(r"import\s*\*\s*as\s+(\w+)\s+from\s*['\"](\.[^'\"]*)['\"]")
_IMPORT_NAMED = re.compile(r"import\s*\{([^}]*)\}\s*from\s*['\"](\.[^'\"]*)['\"]")
_REQUIRE = re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"](\.[^'\"]*)['\"]\s*\)")
_REQUIRE_DESTR = re.compile(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['\"](\.[^'\"]*)['\"]\s*\)")
_REQUIRE_INLINE = re.compile(r"require\(\s*['\"](\.[^'\"]*)['\"]\s*\)")
_FASTIFY_HOOKS = re.compile(r"(?:preHandler|onRequest|preValidation|preParsing)\s*:\s*(\[[^\]]*\]|[\w.$]+)")
_STATIC_RECV = ("app", "router", "fastify", "server")


@dataclass
class RawRoute:
    recv: str
    method: str
    path: str
    line: int
    guards: tuple[str, ...]


@dataclass
class RawMount:
    recv: str
    prefix: str
    target_var: str | None
    target_spec: str | None  # name imported from another file, or inline require path
    guards: tuple[str, ...]
    all_receivers: bool = False


@dataclass
class PrefixUse:
    recv: str
    template: str
    guards: tuple[str, ...]
    line: int


@dataclass
class FileModel:
    rel: str
    framework: str
    routes: list[RawRoute] = field(default_factory=list)
    mounts: list[RawMount] = field(default_factory=list)
    uses: list[PrefixUse] = field(default_factory=list)
    router_vars: set[str] = field(default_factory=set)
    imports: dict[str, str] = field(default_factory=dict)


def _imports(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for rx in (_IMPORT_DEFAULT, _IMPORT_STAR, _REQUIRE):
        for m in rx.finditer(text):
            out[m.group(1)] = m.group(2)
    for rx in (_IMPORT_NAMED, _REQUIRE_DESTR):
        for m in rx.finditer(text):
            for part in m.group(1).split(","):
                name = re.split(r"\s+as\s+|:", part.strip())[-1].strip()
                if name:
                    out[name] = m.group(2)
    return out


def _hook_guards(opts: str) -> list[str]:
    out: list[str] = []
    for m in _FASTIFY_HOOKS.finditer(opts):
        for item in re.findall(r"[\w$.]+", m.group(1)):
            if is_guard_name(item):
                out.append(item)
    return out


def _route_guards(args: list[str]) -> list[str]:
    guards: list[str] = []
    trailing = args[1:]
    if len(trailing) > 1 and trailing[0].startswith("{"):
        guards.extend(_hook_guards(trailing[0]))
        trailing = trailing[1:]
    return guards + middleware_guards([a for a in trailing if not a.startswith("{")])


def _mount_target(arg: str, model: FileModel) -> tuple[str | None, str | None]:
    inline = _REQUIRE_INLINE.search(arg)
    if inline and arg.lstrip().startswith("require"):
        return None, inline.group(1)
    name = arg.split(".")[0].strip()
    if re.fullmatch(r"[\w$]+", arg) and arg in model.router_vars:
        return arg, None
    if name in model.imports:
        return None, model.imports[name]
    return None, None


class _Parser:
    def __init__(self, rel: str, text: str) -> None:
        self.text = mask_comments(text)
        self.lines = LineIndex(text)
        self.scope = JsScope(self.text)
        fw = "fastify" if re.search(r"fastify", text, re.IGNORECASE) else "express"
        self.model = FileModel(rel=rel, framework=fw)
        self.model.imports = _imports(self.text)
        roots = {m.group(1) for m in _ROOT_ASSIGN.finditer(self.text)}
        routers = {m.group(1) for m in _ROUTER_ASSIGN.finditer(self.text)}
        self.model.router_vars = routers | ({"router"} if "router" not in roots else set())
        names = sorted(roots | routers | set(_STATIC_RECV), key=len, reverse=True)
        self.recv = r"(?<![\w$])(?:this\.)?(" + "|".join(re.escape(n) for n in names) + ")"

    def run(self) -> FileModel:
        self._verbs()
        self._route_chains()
        self._route_objects()
        self._mounts()
        return self.model

    def _add(self, recv: str, method: str, raw_path: str, offset: int, guards: list[str]) -> None:
        for p in path_values(raw_path, self.scope) or []:
            if p == "" or p.startswith("/"):
                m = "ANY" if method.lower() == "all" else method.upper()
                self.model.routes.append(
                    RawRoute(recv, m, p, self.lines.line(offset), dedupe(guards))
                )

    def _verbs(self) -> None:
        for m in re.finditer(self.recv + rf"\s*\.\s*({METHODS})\s*\(", self.text):
            scanned = scan_call_args(self.text, m.end() - 1)
            if scanned and scanned[0]:
                args = scanned[0]
                self._add(m.group(1), m.group(2), args[0], m.start(), _route_guards(args))

    def _route_chains(self) -> None:
        for m in re.finditer(self.recv + r"\s*\.\s*route\s*\(", self.text):
            scanned = scan_call_args(self.text, m.end() - 1)
            if not scanned or not scanned[0] or scanned[0][0].startswith("{"):
                continue
            path, pos = scanned[0][0], scanned[1] + 1
            while True:
                chained = re.compile(rf"\s*\.\s*({METHODS})\s*\(").match(self.text, pos)
                if not chained:
                    break
                inner = scan_call_args(self.text, chained.end() - 1)
                if not inner:
                    break
                guards = middleware_guards(inner[0])
                self._add(m.group(1), chained.group(1), path, pos + chained.start(1), guards)
                pos = inner[1] + 1

    def _route_objects(self) -> None:
        for m in re.finditer(self.recv + r"\s*\.\s*route\s*\(\s*\{", self.text):
            scanned = scan_call_args(self.text, m.end() - 2)
            if not scanned:
                continue
            body = scanned[0][0]
            url = re.search(r"(?:url|path)\s*:\s*(['\"`][^'\"`]*['\"`])", body)
            verbs = re.search(r"method\s*:\s*(\[[^\]]*\]|['\"]\w+['\"])", body)
            if not url or not verbs:
                continue
            for v in re.findall(r"['\"](\w+)['\"]", verbs.group(1)):
                self._add(m.group(1), v, url.group(1), m.start(), _hook_guards(body))

    def _mounts(self) -> None:
        for m in re.finditer(self.recv + r"\s*\.\s*use\s*\(", self.text):
            scanned = scan_call_args(self.text, m.end() - 1)
            if not scanned or not scanned[0]:
                continue
            self._mount_from_use(m, scanned[0])
        for m in re.finditer(self.recv + r"\s*\.\s*register\s*\(", self.text):
            scanned = scan_call_args(self.text, m.end() - 1)
            if scanned and scanned[0]:
                self._mount_from_register(m.group(1), scanned[0])

    def _mount_from_use(self, m: re.Match[str], args: list[str]) -> None:
        paths = path_values(args[0], self.scope)
        rest = args[1:] if paths else args
        prefix = (paths or [""])[0]
        guards = [n for n in (callee_name(a) for a in rest) if n and is_guard_name(n)]
        targets = [_mount_target(a, self.model) for a in rest]
        targets = [t for t in targets if t != (None, None)]
        for var, spec in targets:
            self.model.mounts.append(RawMount(m.group(1), prefix, var, spec, dedupe(guards)))
        if not targets and paths and guards:
            for p in paths:
                self.model.uses.append(
                    PrefixUse(m.group(1), normalise_template(p), dedupe(guards), self.lines.line(m.start()))
                )

    def _mount_from_register(self, recv: str, args: list[str]) -> None:
        var, spec = _mount_target(args[0], self.model)
        if (var, spec) == (None, None):
            return
        prefix = ""
        if len(args) > 1:
            pm = re.search(r"prefix\s*:\s*(['\"`][^'\"`]*['\"`])", args[1])
            prefix = string_value(pm.group(1)) or "" if pm else ""
        self.model.mounts.append(RawMount(recv, prefix, var, spec, (), all_receivers=True))


def parse_file(rel: str, text: str) -> FileModel | None:
    """Parse one JS/TS file, or ``None`` when it has nothing route-like."""
    if not PREFILTER.search(text):
        return None
    model = _Parser(rel, text).run()
    return model if (model.routes or model.mounts) else None


__all__ = ["FileModel", "PrefixUse", "RawMount", "RawRoute", "parse_file", "split_top_level"]
