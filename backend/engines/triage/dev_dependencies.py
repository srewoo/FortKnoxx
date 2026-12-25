"""Send vulnerabilities in build and test tools to "needs review".

A flaw in a linter or test runner can't be attacked in the running product.
Malicious packages are the exception: they harm whoever installs them.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from .advisories import is_dependency, package_of
from .js_lockfiles import READERS, Package

logger = logging.getLogger(__name__)

DEV_ONLY = "only used to build or test the code; not part of what you ship"
_JS_MANIFEST = re.compile(r"(^|/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml)$")
_DEV_REQUIREMENTS = re.compile(
    r"(^|/)((requirements[-_./]?)?(dev|develop|development|test|tests|testing|lint|docs|ci)([-_.]requirements)?)\.txt$"
)
_MALICIOUS = re.compile(r"\bmalicious (code|package|version|release)\b|\bmalware\b|\bMAL-\d{4}-\d+", re.I)


def is_dev_requirements(path: str) -> bool:
    return bool(_DEV_REQUIREMENTS.search(path))


def dev_only_packages(repo_path: str) -> set[Package]:
    """npm packages no project in the repository ships. Empty if a lock file can't be read."""
    shipped: set[Package] = set()
    every: set[Package] = set()
    for name, reader in READERS.items():
        for lock in Path(repo_path).rglob(name):
            if "node_modules" in lock.parts:
                continue
            try:
                here, everything = reader(lock)
            except Exception as exc:  # noqa: BLE001 - an unknown format must not hide anything
                logger.warning("Cannot tell development packages apart, %s: %s", lock.name, exc)
                return set()
            shipped |= here
            every |= everything
    return {(n.lower(), v) for n, v in every} - {(n.lower(), v) for n, v in shipped}


def mark_dev_only(
    findings: list[dict[str, Any]], repo_path: str, unproven: frozenset[str] = frozenset()
) -> int:
    """Set ``dev_only`` and a review hint in place; returns how many were marked.

    ``unproven``: paths a pull request named, whose names say nothing about their use.
    """
    dependencies = [f for f in findings if is_dependency(f)]
    manifests = [str(p) for f in dependencies for p in f.get("manifests") or [f.get("file_path")]]
    packages = dev_only_packages(repo_path) if any(_JS_MANIFEST.search(m) for m in manifests) else set()
    marked = 0
    for finding in dependencies:
        paths = [str(p) for p in finding.get("manifests") or [finding.get("file_path")]]
        if all(_JS_MANIFEST.search(p) for p in paths):
            dev = package_of(finding) in packages
        else:
            dev = all(_DEV_REQUIREMENTS.search(p) and p not in unproven for p in paths)
        text = f"{finding.get('title')} {finding.get('advisory_ids')} {str(finding.get('description'))[:500]}"
        if dev and not _MALICIOUS.search(text):
            finding["dev_only"] = True
            finding["review_hint"] = DEV_ONLY
            marked += 1
    return marked
