"""Identify and merge vulnerable-dependency findings.

Trivy, Grype, Snyk and OSV name one vulnerability by CVE, GHSA or a database id
(GO-, PYSEC-, RUSTSEC-). Two findings are the same problem if they share any id
for the same package and version. Two different ids are never merged.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from .go_version import build_evidence
from .hidden import record_merge

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
_ID = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|(?:GO|PYSEC|RUSTSEC)-\d{4}-\d+)\b", re.I)
_CATEGORIES = frozenset({"vulnerable-dependency", "dependency"})
_MANIFESTS = re.compile(
    r"(go\.(mod|sum)|package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|poetry\.lock|Pipfile(\.lock)?"
    r"|pyproject\.toml|pom\.xml|build\.gradle(\.kts)?|Cargo\.(toml|lock)|Gemfile(\.lock)?|composer\.(json|lock)"
    r"|requirements/[^/]+\.(txt|in)|[^/]*requirements[^/]*\.(txt|in)|constraints[^/]*\.txt|setup\.(py|cfg)|(uv|pdm|mix|pubspec)\.lock"
    r"|npm-shrinkwrap\.json|packages\.lock\.json|[^/]+\.(csproj|jar|war|gemspec)|Dockerfile[^/]*|bun\.lockb?)$"
)
GO_STDLIB = "stdlib"


def _canonical_id(value: str) -> str:
    head, _, rest = value.partition("-")
    return f"GHSA-{rest.lower()}" if head.upper() == "GHSA" else value.upper()


def advisory_ids(finding: dict[str, Any]) -> set[str]:
    """Every public advisory id this finding names in its id fields (or else its title)."""
    raw: list[str] = []
    for key in ("advisory_ids", "aliases", "cve_id", "cve"):
        value = finding.get(key)
        raw += value if isinstance(value, list) else [value]
    text = " ".join(str(v) for v in raw if v)
    return {_canonical_id(m) for m in _ID.findall(text) or _ID.findall(str(finding.get("title") or ""))}


def package_of(finding: dict[str, Any]) -> tuple[str, str]:
    """``(name, version)`` in lower case and without a leading ``v``; empty strings if unknown."""
    info = finding.get("package_info") if isinstance(finding.get("package_info"), dict) else {}
    name = finding.get("package") or finding.get("package_name") or info.get("name") or ""
    version = finding.get("installed_version") or finding.get("package_version") or info.get("version") or ""
    if not name:
        name, _, version = str(finding.get("code_snippet") or "").strip().rpartition("@")
    return str(name).strip().lower(), str(version).strip().removeprefix("v")


def is_dependency(finding: dict[str, Any]) -> bool:
    if str(finding.get("category") or "").lower() in _CATEGORIES:
        return True
    return bool(finding.get("package") or finding.get("package_name")) and bool(advisory_ids(finding))


def primary_id(ids: Iterable[str]) -> str | None:
    """The id people know best: CVE, then GHSA, then the rest."""
    rank = {"CVE": 0, "GHSA": 1}
    return min(ids, key=lambda i: (rank.get(i.split("-")[0], 2), i), default=None)


def worst_severity(findings: Iterable[dict[str, Any]]) -> str:
    known = [s for f in findings if (s := str(f.get("severity") or "").lower()) in SEVERITY_ORDER]
    return max(known, key=SEVERITY_ORDER.index, default="medium")


def scanners_of(findings: Iterable[dict[str, Any]]) -> list[str]:
    names = (n for f in findings for n in f.get("detected_by_scanners") or [f.get("detected_by")])
    return sorted({str(n) for n in names if n}, key=str.lower)


def _same_package(a: str, b: str) -> bool:
    """Snyk names the Go package (``otel/baggage``), the others its module (``otel``)."""
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _version_key(version: str) -> str:
    return re.split(r"[+\s]", version)[0]


def _merge(group: list[dict[str, Any]]) -> dict[str, Any]:
    packages = [package_of(f) for f in group]
    name, version = min((p for p in packages if p[0]), key=lambda p: len(p[0]), default=("", ""))
    ids = set().union(*(advisory_ids(f) for f in group))
    base = max(group, key=lambda f: len(str(f.get("description") or "")))
    title = next(
        (str(f["title"]) for f in group if f.get("title") and "Vulnerable" not in str(f["title"])),
        base["title"],
    )
    manifests = [p for f in group if _MANIFESTS.search(p := str(f.get("file_path") or ""))]
    merged = {
        **base,
        "title": title if not name or name in title.lower() else f"{name}: {title}",
        "severity": worst_severity(group),
        "category": "vulnerable-dependency",
        "owasp_category": "A06",
        "package": name,
        "installed_version": version,
        "advisory_ids": sorted(ids),
        "cve_id": primary_id(ids),
        "cvss_score": max((f["cvss_score"] for f in group if f.get("cvss_score")), default=None),
        "cwe": next((f["cwe"] for f in group if f.get("cwe")), None),
        "file_path": min(manifests, key=lambda p: (p.count("/"), p), default=base.get("file_path")),
        "manifests": sorted(set(manifests)) or [base.get("file_path")],
        "code_snippet": f"{name}@{version}" if name else base.get("code_snippet"),
        "fixed_version": next(
            (str(v) for f in group if (v := f.get("fixed_version") or f.get("fixed_in"))), None
        ),
        "detected_by_scanners": scanners_of(group),
    }
    for key in ("vulnerable_symbols", "vulnerable_modules"):  # only one scanner reports them
        if named := sorted({str(n) for f in group for n in f.get(key) or []}):
            merged[key] = named
    if ecosystem := next((f["ecosystem"] for f in group if f.get("ecosystem")), None):
        merged["ecosystem"] = ecosystem
    return merged


def _merge_and_record(group: list[dict[str, Any]], dropped: list[dict] | None) -> dict[str, Any]:
    merged = _merge(group)
    base = max(group, key=lambda f: len(str(f.get("description") or "")))  # the one _merge built on
    for other in group:
        if other is not base:
            record_merge(merged, other, dropped)
    return merged


def merge_dependencies(
    findings: list[dict[str, Any]], dropped: list[dict] | None = None
) -> list[dict[str, Any]]:
    """Merge reports of one vulnerability in one package. Other findings pass through in order."""
    others, groups = [], []  # type: list[dict[str, Any]], list[dict[str, Any]]
    for finding in findings:
        if not is_dependency(finding):
            others.append(finding)
            continue
        (name, version), ids = package_of(finding), advisory_ids(finding)
        new = {"names": {name}, "version": _version_key(version), "ids": set(ids), "items": [finding]}
        if not ids:  # nothing to compare: only an exact repeat is the same finding
            new["ids"] = {f"title:{finding.get('title')}|{str(finding.get('description') or '')[:200]}"}
        rest = []
        for group in groups:
            related = any(_same_package(a, b) for a in group["names"] for b in new["names"])
            if related and group["version"] == new["version"] and group["ids"] & new["ids"]:
                new = {**new, "names": group["names"] | new["names"], "ids": group["ids"] | new["ids"],
                       "items": group["items"] + new["items"]}  # fmt: skip
            else:
                rest.append(group)
        groups = [*rest, new]
    return others + [_merge_and_record(g["items"], dropped) for g in groups]


def fold_go_stdlib(
    findings: list[dict[str, Any]], repo_path: str | None = None, dropped: list[dict] | None = None
) -> list[dict[str, Any]]:
    """Turn all Go standard-library advisories into one "check your Go version" finding.

    Scanners read the version from the ``go`` line of go.mod. That is the oldest
    version the code accepts. The finding stands if a Dockerfile or CI file shows
    that this version really builds it, and is a question otherwise.
    """
    std = [f for f in findings if is_dependency(f) and package_of(f)[0] == GO_STDLIB]
    if not std:
        return findings
    ids = set().union(*(advisory_ids(f) for f in std))
    version = package_of(std[0])[1]
    is_built, why = (build_evidence(repo_path, version) if repo_path else None) or (
        False,
        "go.mod gives the minimum Go version, not the one that builds the code",
    )
    folded = {
        **std[0],
        "title": f"Go {version} has {len(std)} known vulnerabilities: check the version that builds this code",
        "description": (
            f"go.mod allows Go {version}, which has {len(std)} published standard-library vulnerabilities. "
            "They only affect you if the code is built with that version. Check the Go version in your "
            f"Dockerfile or CI, and keep it on the latest patch release. Here: {why}.\n\nAdvisories: "
            + ", ".join(sorted(primary_id(advisory_ids(f)) or "?" for f in std))
        ),
        "severity": worst_severity(std),
        "advisory_ids": sorted(ids),
        "cve_id": None,
        "detected_by_scanners": scanners_of(std),
        "code_snippet": f"go {version}",
    }
    if not is_built:
        folded["review_hint"] = why
    for other in std[1:]:
        record_merge(folded, other, dropped)
    return [f for f in findings if not any(f is s for s in std)] + [folded]
