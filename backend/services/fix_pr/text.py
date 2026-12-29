"""Title, commit message and description of a proposed change.

Finding text comes from scanned code and tools, so all of it is untrusted. The
title and commit message use only words from fixed lists. The description quotes
the rest in one code block, with mentions, references and closing words broken.
No model-written prose is included at all: the patch is the only model output.
"""

from __future__ import annotations

import re
from typing import Any

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_BREAK = "\u200b"
_AFTER_SIGN = re.compile(r"([@#!&%~$])")
_CLOSING = re.compile(r"(c)(los)|(f)(ix)|(r)(esolv)|(i)(mplement)", re.IGNORECASE)
_TRACKER_KEY = re.compile(r"(?<=[A-Za-z]{2}-)(?=\d)")


def inert(value: Any, limit: int = 160) -> str:
    """One line that no Git host or issue tracker acts on."""
    line = re.sub(r"\s+", " ", str(value or "")).strip()[:limit]
    line = line.replace("`", "'").replace("<", "(").replace(">", ")")
    line = line.replace("://", f":{_BREAK}//")
    line = _AFTER_SIGN.sub(rf"\1{_BREAK}", line)
    line = _CLOSING.sub(lambda m: _BREAK.join(part for part in m.groups() if part), line)
    return _TRACKER_KEY.sub(_BREAK, line)


def _severity(finding: dict[str, Any]) -> str:
    value = str(finding.get("severity") or "").lower()
    return value if value in _SEVERITIES else "unrated"


def _scanner(finding: dict[str, Any]) -> str:
    name = re.sub(r"[^A-Za-z0-9 ._+-]", "", str(finding.get("detected_by") or ""))[:40].strip()
    return inert(name) or "a scanner"


def title(finding: dict[str, Any]) -> str:
    return f"FortKnoxx: proposed change for a {_severity(finding)} severity finding from {_scanner(finding)}"


def commit_message(finding: dict[str, Any]) -> str:
    return f"{title(finding)}\n\nWritten by a model. Read it before merging."


def _checked(finding: dict[str, Any], proposal: dict[str, Any], head: str) -> list[str]:
    made_for = str(proposal.get("base_commit"))
    again = f" The branch had moved, so it was checked again on commit {head[:12]}." * (head != made_for)
    return [
        "### What was checked",
        f"- The patch applies to commit {made_for[:12]}.{again}",
        f"- {_scanner(finding)} no longer reports the finding on the patched file.",
        "",
        "### What was not checked",
        "- The repository's tests were not run.",
        "- Whether the application still behaves as it did.",
        "- Whether the weakness can be reached another way, or exists elsewhere.",
        "- Only the scanners that reported the finding were run again.",
    ]


def _about(finding: dict[str, Any]) -> list[str]:
    where = f"{inert(finding.get('file_path'))} line {int(finding.get('line_start') or 0)}"
    return [
        "### The finding",
        "```text",
        f"Title: {inert(finding.get('title'))}",
        f"File: {where}",
        f"Severity: {_severity(finding)}",
        f"CWE: {inert(finding.get('cwe'), 40) or 'not recorded'}",
        "```",
    ]


def body(finding: dict[str, Any], proposal: dict[str, Any], head: str) -> str:
    provider = inert(proposal.get("provider"), 40) or "not recorded"
    lines = [
        "A person asked FortKnoxx to open this. The patch was written by a model "
        f"(provider: {provider}) and has not been reviewed by a person. Read it before merging.",
        "",
        *_checked(finding, proposal, head),
        "",
        *_about(finding),
    ]
    if "secret" in f"{finding.get('category')} {finding.get('title')}".lower():
        lines += ["", "The old value stays in the Git history. Replace the secret where it is issued."]
    return "\n".join(lines)
