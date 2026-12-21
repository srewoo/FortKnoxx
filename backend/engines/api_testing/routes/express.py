"""Express and Fastify routes, with mounted-router prefix resolution."""

from __future__ import annotations

import posixpath

from .express_parse import FileModel, RawMount, parse_file
from .files import RepoFiles
from .guards import dedupe
from .model import Route
from .paths import join_paths, normalise_template

JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_TRY = ("", ".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.js")
_MAX_DEPTH = 6


def _resolve_import(repo: RepoFiles, from_rel: str, spec: str) -> str | None:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(from_rel), spec))
    for suffix in _TRY:
        cand = base + suffix
        if repo.has(cand) and cand.endswith(JS_SUFFIXES):
            return cand
    return None


class _Graph:
    """Mount edges between (file, receiver) nodes."""

    def __init__(self, repo: RepoFiles, models: dict[str, FileModel]) -> None:
        self.models = models
        self.by_var: dict[tuple[str, str], list[tuple[str, RawMount]]] = {}
        self.by_file: dict[str, list[tuple[str, RawMount]]] = {}
        for rel, model in models.items():
            for mount in model.mounts:
                self._index(repo, rel, mount)

    def _index(self, repo: RepoFiles, rel: str, mount: RawMount) -> None:
        if mount.target_var:
            self.by_var.setdefault((rel, mount.target_var), []).append((rel, mount))
            return
        target = _resolve_import(repo, rel, mount.target_spec or "")
        if target and target in self.models:
            self.by_file.setdefault(target, []).append((rel, mount))

    def _inbound(self, rel: str, recv: str) -> list[tuple[str, RawMount]]:
        model = self.models[rel]
        out = list(self.by_var.get((rel, recv), []))
        for parent, mount in self.by_file.get(rel, []):
            if mount.all_receivers or recv in model.router_vars:
                out.append((parent, mount))
        return out

    def chains(
        self, rel: str, recv: str, seen: frozenset[tuple[str, str]] = frozenset(), depth: int = 0
    ) -> list[tuple[str, tuple[str, ...]]]:
        inbound = self._inbound(rel, recv)
        if not inbound or depth > _MAX_DEPTH:
            return [("", ())]
        out: list[tuple[str, tuple[str, ...]]] = []
        for parent, mount in inbound:
            node = (parent, mount.recv)
            if node in seen:
                continue
            for prefix, guards in self.chains(parent, mount.recv, seen | {node}, depth + 1):
                out.append((join_paths(prefix, mount.prefix), guards + mount.guards))
        return out or [("", ())]


def _segments_match(prefix: str, template: str) -> bool:
    p = [s for s in prefix.split("/") if s]
    t = [s for s in template.split("/") if s]
    if len(p) > len(t):
        return False
    return all(a == b or (a.startswith("{") and b.startswith("{")) for a, b in zip(p, t, strict=False))


def _use_guards(model: FileModel, recv: str, template: str, line: int) -> list[str]:
    out: list[str] = []
    for use in model.uses:
        if use.recv == recv and use.line < line and _segments_match(use.template, template):
            out.extend(use.guards)
    return out


def extract(repo: RepoFiles) -> list[Route]:
    models: dict[str, FileModel] = {}
    for rel in repo.list(JS_SUFFIXES):
        model = parse_file(rel, repo.read(rel))
        if model:
            models[rel] = model
    graph = _Graph(repo, models)
    routes: list[Route] = []
    for rel, model in models.items():
        for raw in model.routes:
            for prefix, mount_guards in graph.chains(rel, raw.recv):
                template = normalise_template(join_paths(prefix, raw.path))
                guards = dedupe(
                    list(mount_guards) + _use_guards(model, raw.recv, template, raw.line) + list(raw.guards)
                )
                routes.append(Route(raw.method, template, rel, raw.line, model.framework, guards))
    return routes
