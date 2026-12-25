"""Findings a tool would have hidden because of a comment in the code (``nosec``, ``nosemgrep``, ...).

Once merged, such a comment is the repository's decision: the finding goes to the
suppressed store. In a pull request that adds the comment, the finding stays.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

STAGE = "inline_comment"
ADDED_NOTE = (
    "A comment of this kind was added in this pull request (or its file was renamed into use), "
    "so muting it has no effect here."
)


def split_inline_suppressed(
    findings: list[dict[str, Any]], comment_added: Callable[[dict[str, Any]], bool] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """``(kept, suppressed)``. ``comment_added`` is None outside pull request scans."""
    kept: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    for finding in findings:
        if finding.get("inline_suppressed") is not True:
            kept.append(finding)
        elif comment_added and comment_added(finding):
            kept.append({**finding, "inline_suppressed": False, "suppression_note": ADDED_NOTE})
        else:
            directive = str(finding.get("inline_suppression") or "a comment in the code")
            hidden = {"suppressed_reason": f"inline comment: {directive[:200]}", "stage": STAGE}
            suppressed.append({**finding, **hidden})
    return kept, suppressed
