"""``extract_policies``: derive the intended access policy of every route from code."""

from __future__ import annotations

import re
from collections.abc import Iterable

from ..routes import extract_routes
from ..routes.files import RepoFiles
from ..routes.model import Route
from ..routes.textscan import mask_comments
from .locate_js import JS_SUFFIXES, locate_js, use_spans
from .locate_other import locate_annotated, locate_go, locate_rails
from .locate_py import PyModules, file_level_spans, locate_py
from .model import CodeSpan, Evidence, Handler, IntendedPolicy
from .policy_files import PolicyFiles, load_policy_files
from .signals import ADMIN_WORDS, PUBLIC, Signals, _line_roles, scan_span

_ID_PARAM = re.compile(r"(?:^|_)(?:id|uuid|guid|pk)$|[a-z](?:Id|ID|Uuid|Guid)$|^(?:user|account|order|basket|owner)(?:name)?$", re.I)
_PARAM = re.compile(r"\{(\w+)\}")
_ROLEISH = re.compile(r"role|permission|scope", re.I)
_PAGE_FILE = ("nextjs", "sveltekit")


def id_params(template: str) -> tuple[str, ...]:
    return tuple(p for p in _PARAM.findall(template) if _ID_PARAM.search(p))


def _whole_file(repo: RepoFiles, route: Route) -> Handler | None:
    raw = repo.read(route.file)
    if not raw:
        return None
    return Handler(route.file, route.line, (CodeSpan(route.file, 1, mask_comments(raw), raw),))


class _Locator:
    def __init__(self, repo: RepoFiles) -> None:
        self.repo = repo
        self.py = PyModules(repo)

    def handler(self, r: Route) -> Handler | None:
        if r.framework in _PAGE_FILE:
            return _whole_file(self.repo, r)
        f = r.file
        if f.endswith(".py"):
            return locate_py(self.py, f, r.line)
        if f.endswith(JS_SUFFIXES) and r.framework != "nestjs":
            return locate_js(self.repo, f, r.line)
        if f.endswith((".java", ".kt", ".ts", ".tsx")):
            return locate_annotated(self.repo, f, r.line)
        if f.endswith(".go"):
            return locate_go(self.repo, f, r.line)
        if f.endswith(".rb"):
            return locate_rails(self.repo, f, r.line, r.method, r.template)
        return None

    def extra_spans(self, r: Route) -> list[CodeSpan]:
        if r.file.endswith(".py"):
            return file_level_spans(self.py, r.file)
        if r.file.endswith(JS_SUFFIXES) and r.framework != "nestjs":
            return use_spans(self.repo, r.file, r.line, r.template)
        return []


def handler_locator(repo_path: str) -> _Locator:
    """For other modules that need a route's handler source."""
    return _Locator(RepoFiles(repo_path))


def _guard_evidence(route: Route, sig: Signals) -> None:
    for g in route.guards:
        if PUBLIC.search(g):
            sig.public.append(Evidence(route.file, route.line, f"guard: {g}", "public"))
            continue
        ev = Evidence(route.file, route.line, f"guard: {g}", "guard")
        sig.auth.append(ev)
        roles = _line_roles(g)
        if not roles and _ROLEISH.search(g) and not ADMIN_WORDS.search(g):
            roles = [g.rsplit(".", 1)[-1].lower()]
        for role in roles:
            sig.roles.setdefault(role, Evidence(route.file, route.line, f"guard: {g}", "role"))


def _policy(route: Route, handler: Handler | None, sig: Signals, files: PolicyFiles) -> IntendedPolicy:
    rules = files.for_route(route)
    for rule in rules:
        sig.auth.append(rule.evidence)
        for role in rule.roles:
            sig.roles.setdefault(role, rule.evidence)
        if rule.ownership:
            sig.ownership.append(Evidence(rule.evidence.file, rule.evidence.line, rule.evidence.snippet, "ownership"))
    owned_by_file = any(r.ownership for r in rules)
    found = handler is not None
    auth: bool | None = True if sig.auth else (False if sig.public else None)
    ownership: bool | None = True if sig.ownership else (False if found else None)
    notes = () if found else ("handler not located; ownership unknown",)
    if owned_by_file:
        ownership = True
    evidence = [*sig.auth[:3], *sig.roles.values(), *sig.ownership[:3], *sig.public[:2]]
    return IntendedPolicy(
        route=route, requires_auth=auth, roles=tuple(sorted(sig.roles)), ownership_check=ownership,
        evidence=tuple(dict.fromkeys(evidence)), handler_found=found, id_params=id_params(route.template), notes=notes,
    )


def extract_policies(repo_path: str, routes: Iterable[Route] | None = None) -> list[IntendedPolicy]:
    """Intended policy for each route (extracted from ``repo_path`` when ``routes`` is omitted)."""
    repo = RepoFiles(repo_path)
    chosen = list(routes) if routes is not None else extract_routes(repo_path)
    files = load_policy_files(repo)
    locator = _Locator(repo)
    out: list[IntendedPolicy] = []
    for route in chosen:
        handler = locator.handler(route)
        sig = Signals()
        for span in [*(handler.spans if handler else ()), *locator.extra_spans(route)]:
            scan_span(span, sig)
        _guard_evidence(route, sig)
        out.append(_policy(route, handler, sig, files))
    return out
