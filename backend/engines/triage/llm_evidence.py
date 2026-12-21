"""Deterministic evidence check on LLM verdicts (PRD Part II task 1.4).

An LLM verdict that *raises* confidence in a finding (triage
``true_positive``, adversarial ``verified``) must cite the code it relied
on: ``{"file", "line_start", "line_end", "quote"}``. Code, not a model,
then checks that

  * the file exists inside the repository,
  * the line range is valid and at most ``MAX_SPAN`` lines,
  * the quote appears verbatim (whitespace-normalised) in those lines.

A verdict that fails is downgraded to the "needs review" verdict of its
stage, and the original is kept for audit. Verdicts that lower confidence
are not checked: a wrong "false positive" call is already conservative
because the finding stays stored and reviewable.

Rollback: ``FORTKNOXX_LLM_EVIDENCE_CHECK=0``.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

MAX_SPAN = 160
MIN_QUOTE_CHARS = 6  # a one-token quote would match almost any window
_WS = re.compile(r"\s+")

# stage key → (confidence-raising verdict, downgrade verdict)
_STAGES = {
    "triage": ("true_positive", "needs_context"),
    "adversarial_triage": ("verified", "needs_validation"),
}

EVIDENCE_PROMPT = (
    ' When the verdict is "{raising}", also include "evidence": {{"file": "<repo-relative path>", '
    '"line_start": <int>, "line_end": <int>, "quote": "<exact code copied from those lines>"}}. '
    "Copy the quote verbatim from the code shown; a verdict without a matching quote is discarded."
)


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_LLM_EVIDENCE_CHECK", "1") != "0"


def parse_evidence(data: dict[str, Any]) -> dict[str, Any] | None:
    """Coerce the model's ``evidence`` object; ``None`` when absent or malformed."""
    ev = data.get("evidence")
    if not isinstance(ev, dict):
        return None
    try:
        return {
            "file": str(ev.get("file") or "")[:500],
            "line_start": int(ev.get("line_start")),
            "line_end": int(ev.get("line_end", ev.get("line_start"))),
            "quote": str(ev.get("quote") or "")[:4000],
        }
    except (TypeError, ValueError):
        return None


def _normalise(text: str) -> str:
    return _WS.sub(" ", text).strip()


def check_citation(repo_path: str, evidence: dict[str, Any] | None) -> str | None:
    """Return why the citation is invalid, or ``None`` when it checks out."""
    if not evidence or not evidence.get("file"):
        return "no evidence cited"
    root = Path(repo_path).resolve()
    target = (root / str(evidence["file"]).lstrip("/")).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        return f"cited file does not exist: {evidence['file']}"
    try:
        start, end = int(evidence["line_start"]), int(evidence["line_end"])
    except (KeyError, TypeError, ValueError):
        return "citation has no usable line numbers"
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if start < 1 or end < start or end > len(lines):
        return f"invalid line range {start}-{end} (file has {len(lines)} lines)"
    if end - start + 1 > MAX_SPAN:
        return f"line range spans {end - start + 1} lines (max {MAX_SPAN})"
    quote = _normalise(str(evidence.get("quote") or ""))
    if len(quote.replace(" ", "")) < MIN_QUOTE_CHARS:
        return "quote too short to verify"
    if quote not in _normalise("\n".join(lines[start - 1:end])):
        return f"quote not found at {evidence['file']}:{start}-{end}"
    return None


def enforce_llm_evidence(findings: list[dict[str, Any]], repo_path: str) -> int:
    """Check every confidence-raising verdict in place; return how many were downgraded."""
    if not enabled():
        return 0
    downgraded = 0
    for finding in findings:
        for stage, (raising, fallback) in _STAGES.items():
            verdict = finding.get(stage)
            if not isinstance(verdict, dict) or verdict.get("verdict") != raising:
                continue
            reason = check_citation(repo_path, verdict.get("evidence"))
            if reason is None:
                verdict["evidence_check"] = {"status": "passed"}
                continue
            finding[stage] = {
                **verdict,
                "verdict": fallback,
                "confidence": min(float(verdict.get("confidence") or 0.0), 0.5),
                "original_verdict": raising,
                "evidence_check": {"status": "failed", "reason": reason},
            }
            downgraded += 1
    return downgraded


_DIFF_FILE = re.compile(r"^(?:---|\+\+\+) (?:[ab]/)?(\S+)", re.MULTILINE)
_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", re.MULTILINE)


def check_diff_scope(diff: str, finding_file: str) -> str | None:
    """Why an LLM-written fix diff is out of scope, or ``None``.

    ``git apply --check`` already proves the diff's context matches the file;
    this proves it only touches the finding's own file, in hunks no larger
    than ``MAX_SPAN``. A diff that edits other files (CI config, build
    scripts) is how a prompt injection in scanned code would escalate.
    """
    want = str(finding_file or "").lstrip("/")
    touched = {p for p in _DIFF_FILE.findall(diff) if p != "/dev/null"}
    if not touched:
        return "diff names no file"
    stray = sorted(p for p in touched if p != want)
    if stray:
        return f"diff edits files other than {want}: {', '.join(stray)[:300]}"
    for old_len, new_len in _HUNK.findall(diff):
        if max(int(old_len or 1), int(new_len or 1)) > MAX_SPAN:
            return f"diff hunk exceeds {MAX_SPAN} lines"
    return None
