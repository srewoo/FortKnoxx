"""Which findings a pull request is responsible for.

``new``      on a line the pull request adds, in a file it creates, in a
             dependency it adds or changes, or next to a change and unknown so
             far: deleting a check can open a hole in the line below it.
             These can block the merge.
``related``  elsewhere in a changed file and unknown so far. Shown, never blocking.

Everything else was there before, or is in a file the pull request doesn't
touch, and is left to the repository's own scans.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from engines.triage.advisories import is_dependency, package_of

from .changes import Changes

NEW, RELATED = "new", "related"
_NEAR = 3


def look(finding: dict[str, Any]) -> tuple[str, str, str] | None:
    """File, weakness and code: the same for an old finding whose surroundings changed.

    A fingerprint contains the neighbouring lines, so editing those gives an
    old finding a new one.
    """
    code = re.sub(r"\s+", "", str(finding.get("code_snippet") or ""))
    weakness = finding.get("cwe") or finding.get("rule_id") or finding.get("category")
    return (str(finding.get("file_path")), str(weakness), code) if code else None


@dataclass(frozen=True)
class Known:
    """The findings of the repository's last scan."""

    fingerprints: frozenset[str]
    looks: frozenset[tuple[str, str, str]] = frozenset()

    @classmethod
    def of(cls, findings: Iterable[dict[str, Any]]) -> Known:
        rows = list(findings)
        return cls(
            frozenset(f["fingerprint"] for f in rows if f.get("fingerprint")),
            frozenset(key for f in rows if (key := look(f))),
        )

    def __contains__(self, finding: dict[str, Any]) -> bool:
        identities = {finding.get("fingerprint"), finding.get("legacy_fingerprint")}
        return bool(identities & self.fingerprints) or look(finding) in self.looks


def _as_before_the_move(finding: dict[str, Any], old_path: str) -> dict[str, Any]:
    named, earlier = finding.get("previous_fingerprints") or (None, None)
    return {**finding, "file_path": old_path, "fingerprint": named, "legacy_fingerprint": earlier}


def _is_known(finding: dict[str, Any], changes: Changes, known: Known | None) -> bool:
    if not known:
        return False
    old_path = changes.renamed.get(str(finding.get("file_path")))
    return finding in known or bool(old_path and _as_before_the_move(finding, old_path) in known)


def in_changed_files(findings: Iterable[dict[str, Any]], changes: Changes) -> list[dict[str, Any]]:
    """Drop the rest early: every later step, some of them paid, then only sees what matters."""
    return [f for f in findings if f.get("file_path") in changes.files]


def _mentions(text: str, package: str) -> bool:
    """Is ``package`` named, and not only as part of another name (``@types/react``, ``react-dom``)?"""
    if not package:
        return False
    text = text.replace("node_modules/", "")
    for match in re.finditer(rf"(?<![\w.-]){re.escape(package)}(?![\w-]|\.[a-zA-Z])", text, re.IGNORECASE):
        if not re.search(r"@[\w.-]+/$", text[max(0, match.start() - 100) : match.start()]):
            return True
    return False


def _touches(finding: dict[str, Any], lines: set[int], *, within: int = 0) -> bool:
    start = finding.get("line_start") or 0
    end = max(finding.get("line_end") or start, start)
    return start > 0 and any(start - within <= line <= end + within for line in lines)


def _role(finding: dict[str, Any], changes: Changes, known: Known | None) -> str | None:
    path = str(finding.get("file_path"))
    if path not in changes.files:
        return None
    # A file moved into place is new code, unless its finding was there under the old name. With no
    # earlier scan to say so, a rename that changes nothing about how the file is used counts as that:
    # ``ci.yml.disabled`` or ``notes.txt`` renamed into use does not.
    moved = path in changes.renamed and (
        _is_known(finding, changes, known) or (known is None and path not in changes.switched_on)
    )
    if path in changes.created and not moved:
        return NEW
    if is_dependency(finding):
        if path in changes.unreadable or _mentions(changes.added_text.get(path, ""), package_of(finding)[0]):
            return NEW
    elif (path in changes.unreadable and not _is_known(finding, changes, known)) or _touches(
        finding, changes.added_lines.get(path, set())
    ):
        return NEW
    is_near = _touches(finding, changes.edited_lines.get(path, set()), within=_NEAR)
    if known is None:  # nobody can tell whether it is new, so it is shown but doesn't block
        return RELATED if is_near else None
    if _is_known(finding, changes, known):
        return None
    return NEW if is_near and not is_dependency(finding) else RELATED


def select(findings: Iterable[dict[str, Any]], changes: Changes, known: Known | None) -> list[dict[str, Any]]:
    """The findings to report, marked with ``pull_request_role``.

    ``known``: findings of the repository's last full scan, None if there is none.
    """
    reported = []
    for finding in findings:
        role = _role(finding, changes, known)
        if role:
            reported.append({**finding, "pull_request_role": role})
    return reported
