"""What the pipeline takes out of the findings list, and at which stage.

Nothing leaves the list without a trace: a person has to be able to see what
was removed and why, to notice when the pipeline was wrong.
"""

from __future__ import annotations

from typing import Any, Literal, get_args

from .evidence_gate import IN_TEST_CODE

Stage = Literal[
    "dataflow",
    "deduplication",
    "ignore_rule",
    "inline_comment",
    "placeholder",
    "path_filter",
    "low_confidence",
    "test_code",
    "memory",
    "model_review",
    "evidence_gate",
    "unreadable",
]
STAGES: tuple[str, ...] = get_args(Stage)


def removed(finding: dict[str, Any], stage: Stage, reason: str) -> dict[str, Any]:
    return {**finding, "suppressed_stage": stage, "suppressed_reason": reason}


def _location(finding: dict[str, Any]) -> dict[str, Any]:
    keys = ("detected_by", "file_path", "line_start", "line_end", "rule_id", "title")
    return {key: finding.get(key) for key in keys}


def record_merge(kept: dict[str, Any], other: dict[str, Any], dropped: list[dict] | None) -> None:
    """Note on ``kept`` which report it stands for, and keep the report itself in ``dropped``."""
    kept["merged_reports"] = [
        *(kept.get("merged_reports") or []),
        _location(other),
        *(other.get("merged_reports") or []),
    ]
    if dropped is None:
        return
    reason = (
        f"same finding as the one kept at {kept.get('file_path')}:{kept.get('line_start')} "
        f"(reported by {other.get('detected_by') or 'unknown'})"
    )
    dropped.append({**removed(other, "deduplication", reason), "merged_into": kept.get("id")})


def review_stage(finding: dict[str, Any]) -> Stage:
    """Which stage moved a finding to "needs review"."""
    reason = finding.get("review_reason")
    if reason == IN_TEST_CODE:
        return "test_code"
    if finding.get("triage_status") == "false_positive":
        return "memory"
    if reason and reason == finding.get("review_hint"):
        source = finding.get("review_source")
        if source == "llm":
            return "model_review"
        if source == "memory":
            return "memory"
    return "evidence_gate"
