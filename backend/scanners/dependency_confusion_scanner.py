"""Dependency-confusion scanner (PRD Part II task 1.3).

Two parts:
  * Config lint (``depconf_lint``) — always on, purely local.
  * Unclaimed-name check (``FKX-DC-006``) — asks a registry whether an
    internal package name exists publicly. **Off by default**: the request
    itself discloses the internal name to the registry operator. It runs only
    when ``registry_lookup`` is explicitly enabled (public registries) or a
    mirror is configured for that ecosystem (requests go to the mirror only).

Internal names are taken from evidence, never guessed: npm lockfile entries
resolved from a non-public host, and poetry.lock packages with a non-PyPI
``[package.source]``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from scanners.depconf_lint import (
    _finding,
    lint_jvm_repositories,
    lint_npm,
    lint_nuget,
    lint_pip,
    npm_scope_mappings,
    private_npm_packages,
)

logger = logging.getLogger(__name__)

PUBLIC_REGISTRY = {"npm": "https://registry.npmjs.org", "pypi": "https://pypi.org/pypi"}
_PUBLIC_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org"}
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "vendor", "dist", "build", "__pycache__"}
_MAX_BYTES = 5_000_000
_MAX_LOOKUPS = 200


def _walk(repo_path: str):
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def _is_pip_file(name: str) -> bool:
    low = name.lower()
    return (low.endswith(".txt") and ("requirements" in low or "constraints" in low)) or \
        low in ("pip.conf", "pip.ini", "dockerfile") or low.endswith(".dockerfile")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace") if path.stat().st_size <= _MAX_BYTES else None
    except OSError:
        return None


def private_poetry_packages(lock_text: str) -> list[str]:
    try:
        lock = tomllib.loads(lock_text)
    except tomllib.TOMLDecodeError:
        return []
    names = []
    for pkg in lock.get("package") or []:
        url = str((pkg.get("source") or {}).get("url") or "")
        host = urlparse(url).hostname or ""
        if host and host not in _PUBLIC_PYPI_HOSTS:
            names.append(str(pkg.get("name")))
    return names


def lint_repo(repo_path: str) -> tuple[list[dict[str, Any]], dict[str, set[str]]]:
    """Run every lint; also return the evidence-backed internal names per ecosystem."""
    files = [(p, os.path.relpath(p, repo_path)) for p in _walk(repo_path)]
    npmrcs = [t for p, _ in files if p.name == ".npmrc" and (t := _read(p)) is not None]
    mappings = npm_scope_mappings(npmrcs)
    findings: list[dict[str, Any]] = []
    internal: dict[str, set[str]] = {"npm": set(), "pypi": set()}
    for path, rel in files:
        name = path.name
        if not (_is_pip_file(name) or name in ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock",
                                               "build.gradle", "build.gradle.kts", "settings.gradle",
                                               "settings.gradle.kts", "pom.xml")
                or name.lower() == "nuget.config"):
            continue
        text = _read(path)
        if text is None:
            continue
        if _is_pip_file(name):
            findings += lint_pip(rel, text)
        elif name in ("package-lock.json", "npm-shrinkwrap.json"):
            findings += lint_npm(rel, text, mappings)
            internal["npm"] |= set(private_npm_packages(text))
        elif name == "poetry.lock":
            internal["pypi"] |= set(private_poetry_packages(text))
        elif name.lower() == "nuget.config":
            findings += lint_nuget(rel, text)
        else:
            findings += lint_jvm_repositories(rel, text)
    return findings, internal


async def find_unclaimed(
    internal: dict[str, set[str]],
    *,
    registry_lookup: bool,
    mirrors: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """``FKX-DC-006`` for each internal name the registry answers 404 for."""
    mirrors = {k: v.rstrip("/") for k, v in (mirrors or {}).items() if v}
    targets = [
        (eco, name, mirrors.get(eco) or PUBLIC_REGISTRY[eco])
        for eco, names in internal.items()
        if names and (eco in mirrors or registry_lookup)
        for name in sorted(names)
    ][:_MAX_LOOKUPS]
    if not targets:
        return []
    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    findings = []
    try:
        for eco, name, base in targets:
            url = f"{base}/{quote(name, safe='@')}" + ("/json" if eco == "pypi" else "")
            try:
                resp = await client.get(url)
            except httpx.HTTPError as exc:
                logger.warning("dependency confusion lookup failed for %s package: %s", eco, type(exc).__name__)
                continue
            if resp.status_code == 404:
                findings.append(_finding(
                    "FKX-DC-006", "critical", f"{eco}:{name}", 1,
                    f"Internal {eco} package name '{name}' is unclaimed on the public registry",
                    f"`{name}` is installed from a private registry and does not exist on "
                    f"{urlparse(base).hostname}. Anyone can publish it there, and a misrouted install "
                    "would run their code. Register a placeholder, or move it under a scope or "
                    "namespace you own.",
                ))
    finally:
        if owns:
            await client.aclose()
    return findings


class DependencyConfusionScanner:
    async def is_available(self) -> bool:
        return True

    async def scan(
        self,
        repo_path: str,
        *,
        registry_lookup: bool = False,
        mirrors: dict[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        findings, internal = await asyncio.to_thread(lint_repo, repo_path)
        findings += await find_unclaimed(
            internal, registry_lookup=registry_lookup, mirrors=mirrors, http_client=http_client
        )
        return findings
