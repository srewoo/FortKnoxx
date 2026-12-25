"""Dependency manifests that can be audited by reading them.

A package tool run inside a checkout obeys the repository: ``.npmrc`` and
``.yarnrc`` name the server the lock file is sent to and the program that runs,
and for Gradle, Maven or ``setup.py`` projects listing the dependencies means
running the project's own build code. Such tools get a copy with only these.
"""

from __future__ import annotations

import functools
import os
from collections.abc import Awaitable, Callable
from pathlib import PurePosixPath
from typing import Any

from scanners.problems import scan_problem
from utils.checkout_view import checkout_view

_NODE = frozenset({"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"})
# What Snyk reads without running a build tool, besides the Node files.
_SNYK_STATIC = _NODE | frozenset(
    {".snyk", "gemfile", "gemfile.lock", "composer.json", "composer.lock", "pyproject.toml",
     "poetry.lock", "podfile", "podfile.lock"}
)  # fmt: skip
# Listing these dependencies runs code of the repository.
_SNYK_BUILDS = (
    "build.gradle", "build.gradle.kts", "pom.xml", "build.sbt", "setup.py", "requirements.txt",
    "pipfile", "go.mod", "mix.exs", "package.swift", ".csproj", ".sln",
)  # fmt: skip
_DEPENDENCIES = frozenset({"node_modules", ".git"})


def _ours(relative: str, names: frozenset[str]) -> bool:
    path = PurePosixPath(relative)
    return path.name.lower() in names and not _DEPENDENCIES.intersection(path.parts)


def snyk_readable(relative: str) -> bool:
    return _ours(relative, _SNYK_STATIC)


def needs_build(repo_path: str) -> list[str]:
    """Manifests Snyk could only check by running the project's build tool."""
    found = []
    for folder, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in _DEPENDENCIES]
        found += [
            os.path.relpath(os.path.join(folder, name), repo_path)
            for name in files
            if name.lower().endswith(_SNYK_BUILDS)
        ]
    return sorted(found)


def on_node_manifests(scan: Callable[[Any, str], Awaitable[list]]) -> Callable[[Any, str], Awaitable[list]]:
    """Run ``scan`` on a copy that holds nothing but the package manifests and lock files."""

    @functools.wraps(scan)
    async def wrapper(self: Any, repo_path: str) -> list:
        with checkout_view(repo_path, lambda relative: _ours(relative, _NODE)) as view:
            return await scan(self, view)

    return wrapper


def on_readable_manifests(test: Callable[[str], Awaitable[list]]) -> Callable[[str], Awaitable[list]]:
    """Run ``test`` on a copy with the static manifests; report the ones left out."""

    @functools.wraps(test)
    async def wrapper(repo_path: str) -> list:
        if skipped := needs_build(repo_path):
            scan_problem(
                f"Snyk did not check {len(skipped)} dependency files, e.g. {skipped[0]}: "
                "listing their dependencies would run the repository's code"
            )
        with checkout_view(repo_path, snyk_readable) as view:
            if not any(files for _, _, files in os.walk(view)):
                return []
            return await test(view)

    return wrapper
