"""Dependency-confusion config lint (PRD Part II task 1.3, part 1 — always on).

Purely local: reads package-manager config and lockfiles, never the network.
Stable rule IDs ``FKX-DC-00N``:
  001 pip ``--extra-index-url`` (pip picks the highest version across indexes)
  002 npm scoped package resolved from a private registry with no scope mapping
  003 NuGet config with several sources and no ``<clear/>``
  004 NuGet config with several sources and no ``<packageSourceMapping>``
  005 Gradle/Maven: a public repository is searched before a private one
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

PUBLIC_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"}
_PUBLIC_MAVEN = re.compile(
    r"mavenCentral\(\)|jcenter\(\)|google\(\)|gradlePluginPortal\(\)|"
    r"repo1?\.maven\.org|repo\.maven\.apache\.org|jcenter\.bintray\.com|jitpack\.io|maven\.google\.com|"
    r"plugins\.gradle\.org"
)
_EXTRA_INDEX = re.compile(r"(?:--extra-index-url[\s=]+|^\s*extra[-_]index[-_]url\s*=\s*)(\S+)", re.MULTILINE)
_NPMRC_SCOPE = re.compile(r"^\s*(@[\w.-]+):registry\s*=", re.MULTILINE)
_REPO_ENTRY = re.compile(
    r"mavenCentral\(\)|jcenter\(\)|google\(\)|gradlePluginPortal\(\)|"
    r"url\s*[=(]?\s*(?:uri\(\s*)?['\"][^'\"]+['\"]|<url>[^<]+</url>"
)
_NUGET_ADD = re.compile(r"<packageSources>([\s\S]*?)</packageSources>", re.IGNORECASE)


def _finding(rule: str, severity: str, path: str, line: int, title: str, desc: str) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "category": "dependency-confusion",
        "owasp_category": "A08:2021 - Software and Data Integrity Failures",
        "cwe": "CWE-427",
        "description": desc,
        "file_path": path,
        "line_start": line,
        "line_end": line,
        "rule_id": rule,
        "detected_by": "dependency_confusion_scanner",
    }


def _line(text: str, idx: int) -> int:
    return text.count("\n", 0, max(idx, 0)) + 1


def lint_pip(path: str, text: str) -> list[dict[str, Any]]:
    return [
        _finding(
            "FKX-DC-001", "high", path, _line(text, m.start()),
            "pip --extra-index-url enables dependency confusion",
            f"`{path}` adds `{m.group(1)}` as an *extra* index. pip merges every index and installs "
            "the highest version it finds, so anyone who publishes an internal package name to PyPI "
            "with a higher version wins. Use a single `--index-url` that proxies PyPI, or pin hashes "
            "(`--require-hashes`).",
        )
        for m in _EXTRA_INDEX.finditer(text)
    ]


def npm_scope_mappings(npmrc_texts: list[str]) -> set[str]:
    return {m.group(1) for text in npmrc_texts for m in _NPMRC_SCOPE.finditer(text)}


def private_npm_packages(lock_text: str) -> dict[str, str]:
    """``{package name: resolved host}`` for packages a lockfile pulled from a non-public registry."""
    try:
        lock = json.loads(lock_text)
    except ValueError:
        return {}
    out: dict[str, str] = {}
    for key, meta in (lock.get("packages") or lock.get("dependencies") or {}).items():
        if not isinstance(meta, dict) or not meta.get("resolved"):
            continue
        host = urlparse(str(meta["resolved"])).hostname or ""
        name = meta.get("name") or key.rpartition("node_modules/")[2] or key
        if host and host not in PUBLIC_NPM_HOSTS:
            out[name] = host
    return out


def lint_npm(lock_path: str, lock_text: str, scope_mappings: set[str]) -> list[dict[str, Any]]:
    out = []
    for name, host in sorted(private_npm_packages(lock_text).items()):
        if name.startswith("@") and name.split("/")[0] in scope_mappings:
            continue
        scope = name.split("/")[0] if name.startswith("@") else None
        fix = (f"Add `{scope}:registry=https://{host}/` to `.npmrc`." if scope else
               "Move it under an npm scope you own and map that scope in `.npmrc`.")
        out.append(_finding(
            "FKX-DC-002", "high", lock_path, _line(lock_text, lock_text.find(f'"{name}"')),
            f"Private npm package {name} has no registry mapping",
            f"`{name}` was resolved from `{host}`, but nothing pins it to that registry, so a "
            f"package of the same name on the public npm registry can be installed instead. {fix}",
        ))
    return out


def lint_nuget(path: str, text: str) -> list[dict[str, Any]]:
    block = _NUGET_ADD.search(text)
    if not block or len(re.findall(r"<add\b", block.group(1), re.IGNORECASE)) < 2:
        return []
    out = []
    line = _line(text, block.start())
    if not re.search(r"<clear\s*/>", block.group(1), re.IGNORECASE):
        out.append(_finding(
            "FKX-DC-003", "medium", path, line, "NuGet sources inherited without <clear/>",
            "`<packageSources>` lists several feeds without `<clear/>`, so feeds from machine- and "
            "user-level configs (including nuget.org) are merged in. Start the block with `<clear/>`.",
        ))
    if not re.search(r"<packageSourceMapping>", text, re.IGNORECASE):
        out.append(_finding(
            "FKX-DC-004", "high", path, line, "NuGet feeds without packageSourceMapping",
            "Several package feeds are configured but no `<packageSourceMapping>` says which feed "
            "owns which package ID, so an internal package ID can be served from nuget.org. Map "
            "internal ID prefixes to the private feed.",
        ))
    return out


def _repositories_block(text: str) -> tuple[int, str]:
    """``(offset, body)`` of the first Maven ``<repositories>`` or brace-matched Gradle block."""
    maven = re.search(r"<repositories>([\s\S]*?)</repositories>", text)
    if maven:
        return maven.start(), maven.group(1)
    gradle = re.search(r"\brepositories\s*\{", text)
    if not gradle:
        return -1, ""
    depth, i = 1, gradle.end()
    while i < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        i += 1
    return gradle.start(), text[gradle.end():i - 1]


def lint_jvm_repositories(path: str, text: str) -> list[dict[str, Any]]:
    """Flag a public repository declared before a private one (first match wins)."""
    if re.search(r"exclusiveContent|content\s*\{|<mirrorOf>", text):
        return []  # repository content filtering is the documented mitigation
    start, body = _repositories_block(text)
    if start < 0:
        return []
    kinds = ["public" if _PUBLIC_MAVEN.search(entry.group(0)) else "private"
             for entry in _REPO_ENTRY.finditer(body)]
    if not ("public" in kinds and "private" in kinds and kinds.index("public") < kinds.index("private")):
        return []
    return [_finding(
        "FKX-DC-005", "medium", path, _line(text, start),
        "Public Maven repository searched before the private one",
        "A public repository is declared ahead of the private one, so an artifact published "
        "publicly under an internal group ID is resolved first. Declare the private repository "
        "first and restrict it with `exclusiveContent { ... includeGroup(...) }` (Gradle) or a "
        "`<mirrorOf>` rule (Maven).",
    )]
