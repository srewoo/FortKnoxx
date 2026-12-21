"""Deterministic (no LLM) HTTP route extraction from application source.

``extract_routes(repo_path)`` lists routes for Express/Fastify, NestJS, Flask,
FastAPI, Django, Spring, Gin/Echo, Rails and Next.js/SvelteKit file routes so
live access-control tests can target every route instead of guessing.
"""

from __future__ import annotations

from collections.abc import Iterable

from . import express, filebased, go, nest, py_django, py_fastapi, py_flask, rails, spring
from .files import RepoFiles
from .model import Route
from .paths import normalise_file, probe_template
from .pycommon import PyIndex

__all__ = ["Route", "extract_routes", "probe_template", "routes_for_files"]


def _dedupe(routes: Iterable[Route]) -> list[Route]:
    """One Route per (method, template, file); the first line wins and guards are unioned."""
    merged: dict[tuple[str, str, str], Route] = {}
    for r in routes:
        key = (r.method, r.template, r.file)
        prev = merged.get(key)
        if prev is None:
            merged[key] = r
        else:
            guards = tuple(dict.fromkeys(prev.guards + r.guards))
            merged[key] = Route(prev.method, prev.template, prev.file, min(prev.line, r.line), prev.framework, guards)
    return sorted(merged.values(), key=lambda r: (r.file, r.line, r.method, r.template))


def extract_routes(repo_path: str) -> list[Route]:
    """Walk ``repo_path`` and return every route found, de-duplicated."""
    repo = RepoFiles(repo_path)
    py = PyIndex(repo)
    found: list[Route] = []
    for extractor in (express, nest, spring, go, rails, filebased):
        found.extend(extractor.extract(repo))
    for extractor in (py_flask, py_fastapi, py_django):
        found.extend(extractor.extract(py))
    return _dedupe(found)


def routes_for_files(routes: Iterable[Route], changed_files: Iterable[str]) -> list[Route]:
    """Routes registered in any of ``changed_files`` (repo-relative paths)."""
    changed = [normalise_file(f) for f in changed_files]
    out = []
    for r in routes:
        if any(c == r.file or c.endswith("/" + r.file) for c in changed):
            out.append(r)
    return out
