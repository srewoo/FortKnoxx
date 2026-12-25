"""Which findings share an issue, and what a link remembers about each."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from engines.triage.advisories import is_dependency, package_of, scanners_of
from services.notify.content import clean, severity_of
from services.notify.identity import keys_of, place_of
from services.notify.models import ScanKind

_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Subject:
    """The scan the findings come from."""

    scan: Mapping[str, Any]
    repo_id: str
    repository: str
    kind: ScanKind


def rank(severity: str) -> int:
    return _RANK.get(severity, 4)


def worst(severities: Sequence[str]) -> str:
    return min(severities, key=rank, default="")


def group_key_of(finding: Mapping[str, Any], group_by: str, kind: str) -> str:
    found = dict(finding)
    if group_by == "package" and is_dependency(found) and (name := package_of(found)[0]):
        raw = f"{name}\x00{found.get('file_path') or ''}"
        return f"pkg:{hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()[:32]}"
    return keys_of(found, kind)[0]


def group_findings(
    findings: Sequence[dict[str, Any]], group_by: str, kind: str
) -> list[tuple[str, list[dict[str, Any]]]]:
    """Most severe first, so a cap drops the least important ones."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for finding in sorted(findings, key=lambda f: (rank(severity_of(f)), str(f.get("id")))):
        groups.setdefault(group_key_of(finding, group_by, kind), []).append(finding)
    return list(groups.items())


def member_of(finding: Mapping[str, Any], subject: Subject) -> dict[str, Any]:
    """The shape ``services.notify.presence`` reads."""
    aliases = list(keys_of(finding, subject.kind))
    return {
        "key": aliases[0], "aliases": aliases, "finding_id": str(finding.get("id") or ""),
        "scan_id": subject.scan["id"], "scanners": scanners_of([dict(finding)]), "scan_kind": subject.kind,
        "place": place_of(finding), "severity": severity_of(finding), "presence": "present",
        "rule": clean(finding.get("rule_id"), 100),
    }  # fmt: skip
