"""The record of what a scan left out of its findings list, and why.

Kept in its own collection: a scan can leave out more than one document holds.
Findings in "needs review" are listed too, so one place answers "where did my
finding go?".
"""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any

from engines.triage.hidden import STAGES, review_stage
from engines.triage.placeholder_secrets import is_secret_finding
from services.scan_pipeline.llm_review import mask_secrets
from services.scan_pipeline.refine import Refined

logger = logging.getLogger(__name__)

_BATCH = 1000
_SNIPPET = 500
# Masked before it is cut: a cut can take the closing quote a password is recognised by.
_MASK_WINDOW = 20_000
# The scan document has a 16 MB limit; the whole record is in its own collection.
_IN_SCAN = 1000
_IN_SCAN_ITEMS = 50
_NOISE_STAGES = frozenset({"path_filter", "low_confidence"})
_KEPT = (
    "title",
    "severity",
    "category",
    "cwe",
    "rule_id",
    "detected_by",
    "file_path",
    "line_start",
    "line_end",
    "package",
    "installed_version",
    "cve_id",
    "merged_into",
)


def _safe(text: Any) -> str | None:
    """Masked and cut to what a row shows."""
    return None if text is None else mask_secrets(str(text)[:_MASK_WINDOW])[:_SNIPPET]


def _row(finding: dict[str, Any], stage: str, reason: str) -> dict[str, Any]:
    row = {key: finding.get(key) for key in _KEPT}
    # A secret's line is the secret; other code may still quote one.
    code = "" if is_secret_finding(finding) else str(finding.get("code_snippet") or "")
    row["code_snippet"] = _safe(code)
    row["inline_suppression"] = _safe(finding.get("inline_suppression"))
    # ``merged_into`` of another row refers to this.
    return {**row, "finding_id": finding.get("id"), "stage": stage, "reason": _safe(reason)}


def _trimmed(value: Any) -> Any:
    if isinstance(value, str):
        return value[:_SNIPPET]
    if isinstance(value, dict):
        return {key: _trimmed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trimmed(item) for item in value[:_IN_SCAN_ITEMS]]
    return value


def for_scan_document(suppressed: list[dict[str, Any]]) -> dict[str, Any]:
    """The suppressed findings a scan document carries, small enough to store.

    Third-party and low-confidence noise is left to the hidden-findings collection.
    """
    listed = [f for f in suppressed if f.get("suppressed_stage") not in _NOISE_STAGES]
    return {"suppressed_findings": _trimmed_all(listed[:_IN_SCAN]), "suppressed_count": len(listed)}


def _trimmed_all(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_trimmed(finding) for finding in findings]


def rows(refined: Refined) -> list[dict[str, Any]]:
    gone = [
        _row(f, f["suppressed_stage"], str(f.get("suppressed_reason")))
        for f in refined.suppressed + refined.merged
    ]
    held = [_row(f, review_stage(f), str(f.get("review_reason"))) for f in refined.review_findings]
    return gone + held


def summary(refined: Refined) -> dict[str, Any]:
    """The scan document's totals."""
    counts = Counter(row["stage"] for row in rows(refined))
    return {"hidden_total": sum(counts.values()), "hidden_counts": dict(counts)}


async def store(db: Any, scan_id: str, repo_id: str, refined: Refined) -> None:
    docs = [
        {**row, "scan_id": scan_id, "repo_id": repo_id, "seq": seq} for seq, row in enumerate(rows(refined))
    ]
    for start in range(0, len(docs), _BATCH):
        await db.hidden_findings.insert_many(docs[start : start + _BATCH])
    logger.info("Scan %s left %d finding(s) out of its list", scan_id, len(docs))


async def page(db: Any, scan_id: str, stage: str | None, limit: int, offset: int) -> dict[str, Any]:
    query = {"scan_id": scan_id, **({"stage": stage} if stage else {})}
    hide = {"_id": 0, "tenant_id": 0}
    found = await db.hidden_findings.find(query, hide).sort("seq", 1).skip(offset).limit(limit).to_list(limit)
    counts = {
        name: n
        for name in STAGES
        if (n := await db.hidden_findings.count_documents({"scan_id": scan_id, "stage": name}))
    }
    meta = {"limit": limit, "offset": offset, "returned": len(found)}
    meta["total"] = await db.hidden_findings.count_documents(query)
    return {"data": found, "meta": {**meta, "counts_by_stage": counts}}
