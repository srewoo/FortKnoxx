"""File-system routes: Next.js (pages/api, app/**/route) and SvelteKit (+server)."""

from __future__ import annotations

import re

from .files import RepoFiles
from .guards import dedupe
from .model import Route
from .paths import join_paths, normalise_template

_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs")
_VERB_NAMES = ("GET", "POST", "PUT", "DELETE", "PATCH")
_AUTH_CALLS = re.compile(
    r"\b(getServerSession|getSession|getToken|withAuth|withApiAuth|requireAuth|requireUser|auth|currentUser)\s*\("
)
_EXPORT_VERB = re.compile(rf"export\s+(?:async\s+)?(?:function|const)\s+({'|'.join(_VERB_NAMES)})\b")
_EXPORT_LIST = re.compile(r"export\s*\{([^}]*)\}")
_REQ_METHOD = re.compile(r"req(?:uest)?\.method\s*(?:===?|!==?)\s*['\"](\w+)['\"]|case\s+['\"](GET|POST|PUT|DELETE|PATCH)['\"]")


def _segment(seg: str) -> str | None:
    """``[id]`` -> ``{id}``; route groups ``(x)``, slots ``@x`` and ``_private`` drop out."""
    if seg.startswith(("(", "@", "_")):
        return None
    m = re.fullmatch(r"\[\[?(?:\.\.\.)?(\w+)(?:=\w+)?\]?\]", seg)
    return "{" + m.group(1) + "}" if m else seg


def _template(parts: list[str]) -> str:
    segs = [s for s in (_segment(p) for p in parts) if s]
    return normalise_template(join_paths(*segs)) if segs else "/"


def _guards(text: str) -> tuple[str, ...]:
    return dedupe([m.group(1) for m in _AUTH_CALLS.finditer(text)])


def _exported_verbs(text: str) -> list[str]:
    found = {m.group(1) for m in _EXPORT_VERB.finditer(text)}
    for m in _EXPORT_LIST.finditer(text):
        found.update(v for v in re.findall(r"\w+", m.group(1)) if v in _VERB_NAMES)
    return [v for v in _VERB_NAMES if v in found]


def _pages_api(rel: str, text: str) -> list[Route]:
    parts = rel.split("/")
    idx = len(parts) - 1 - parts[::-1].index("api") if "api" in parts else -1
    if "pages" not in parts[:idx] or idx < 0:
        return []
    stem = re.sub(r"\.\w+$", "", parts[-1])
    segs = ["api", *parts[idx + 1 : -1]] + ([] if stem == "index" else [stem])
    verbs = [v.upper() for m in _REQ_METHOD.finditer(text) for v in m.groups() if v] or ["ANY"]
    template = _template(segs)
    return [Route(v, template, rel, 1, "nextjs", _guards(text)) for v in dict.fromkeys(verbs)]


def _app_router(rel: str, text: str, marker: str, framework: str, root: str) -> list[Route]:
    parts = rel.split("/")
    if parts[-1].rsplit(".", 1)[0] != marker or root not in parts[:-1]:
        return []
    verbs = _exported_verbs(text)
    if not verbs:
        return []
    inner = parts[parts.index(root) + 1 : -1]
    template = _template(inner)
    first = next((i for i, ln in enumerate(text.splitlines(), 1) if _EXPORT_VERB.search(ln)), 1)
    return [Route(v, template, rel, first, framework, _guards(text)) for v in verbs]


def extract(repo: RepoFiles) -> list[Route]:
    routes: list[Route] = []
    for rel in repo.list(_SUFFIXES):
        base = rel.rsplit("/", 1)[-1]
        if "/pages/" in "/" + rel and "api/" in rel:
            routes.extend(_pages_api(rel, repo.read(rel)))
        elif base.startswith("route."):
            routes.extend(_app_router(rel, repo.read(rel), "route", "nextjs", "app"))
        elif base.startswith("+server."):
            routes.extend(_app_router(rel, repo.read(rel), "+server", "sveltekit", "routes"))
    return routes
