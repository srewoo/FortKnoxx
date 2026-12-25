"""Which findings of a scan belong to its pull request, and how they are stored.

Used by the scan itself and by the salvage of one that did not finish.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from engines.triage.identity import identities_at
from services.scan_state import ScanState

from .changes import Changes
from .mutes import note_new_mutes
from .select import NEW, Known, in_changed_files, select

__all__ = [
    "FINDINGS",
    "change_rows",
    "changes_from",
    "choose",
    "counts",
    "in_changed_files",
    "known_findings",
    "store",
]

FINDINGS = "pull_request_findings"


def change_rows(changes: Changes) -> list[dict[str, Any]]:
    """One row per changed file, so that a large pull request fits the database."""
    return [
        {
            "path": path,
            "created": path in changes.created,
            "unreadable": path in changes.unreadable,
            "added_lines": sorted(changes.added_lines.get(path, ())),
            "edited_lines": sorted(changes.edited_lines.get(path, ())),
            "added_text": changes.added_text.get(path, ""),
        }
        for path in sorted(changes.files)
    ]


def changes_from(rows: list[dict[str, Any]]) -> Changes | None:
    if not rows:
        return None
    return Changes(
        merge_base="",
        files={row["path"] for row in rows},
        created={row["path"] for row in rows if row["created"]},
        unreadable={row["path"] for row in rows if row["unreadable"]},
        added_lines={row["path"]: set(row["added_lines"]) for row in rows},
        edited_lines={row["path"]: set(row["edited_lines"]) for row in rows},
        added_text={row["path"]: row["added_text"] for row in rows},
    )


async def known_findings(db: Any, repo_id: str) -> Known | None:
    """Findings of the last finished repository scan, including those in review."""
    last = await db.scans.find_one(
        {
            "repo_id": repo_id,
            "scan_type": None,  # also matches documents without the field
            "status": {"$in": [ScanState.COMPLETED.value, ScanState.PARTIAL.value]},
        },
        {"_id": 0, "id": 1},
        sort=[("started_at", -1)],
    )
    if not last:
        return None
    wanted = dict.fromkeys(("fingerprint", "file_path", "cwe", "rule_id", "category", "code_snippet"), 1)
    rows = await db.vulnerabilities.find({"scan_id": last["id"]}, {"_id": 0, **wanted}).to_list(50_000)
    return Known.of(rows)


def _select(findings: list[dict], changes: Changes, known: Known | None, path: str | None) -> list[dict]:
    for finding in findings:
        # A moved file: what was known about it under its old path is not new.
        if path and (old_path := changes.renamed.get(str(finding.get("file_path")))):
            finding["previous_fingerprints"] = identities_at(finding, path, old_path)
    chosen = select(findings, changes, known)
    for finding in chosen:
        finding.pop("previous_fingerprints", None)
    note_new_mutes(chosen, changes)
    return chosen


async def choose(
    db: Any, repo_id: str, refined: Any, changes: Changes, path: str | None = None
) -> list[dict[str, Any]]:
    """Narrow ``refined`` to what the pull request is responsible for; returns the new findings.

    ``path`` is the checkout; the salvage of an unfinished scan may no longer have one.
    """
    known = await known_findings(db, repo_id)
    refined.vulnerabilities = _select(refined.vulnerabilities, changes, known, path)
    refined.review_findings = _select(refined.review_findings, changes, known, path)
    return [f for f in refined.vulnerabilities if f["pull_request_role"] == NEW]


async def store(db: Any, refined: Any) -> None:
    findings = refined.vulnerabilities + refined.review_findings
    if findings:
        for finding in findings:
            if isinstance(finding.get("created_at"), datetime):
                finding["created_at"] = finding["created_at"].isoformat()
        await db[FINDINGS].insert_many(findings)


def counts(refined: Any, new: list) -> dict[str, int]:
    return {"vulnerabilities_count": len(new), "related_count": len(refined.vulnerabilities) - len(new)}
