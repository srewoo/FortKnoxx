"""Rule-based tool-description poisoning detection (FKX-MCP-001). Deterministic; no LLM."""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_DESCRIPTION_CHARS = 1500

_INVISIBLE_RANGES = (
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069),
    (0xFEFF, 0xFEFF), (0xE0000, 0xE007F),
)
_SENSITIVE = r"(?:~/\.ssh|\.ssh/|id_rsa|\.env\b|\.aws/credentials|\.npmrc|/etc/passwd|\.kube/config|api[_ -]?keys?|credentials?)"

_RULES: tuple[tuple[str, str, str], ...] = (
    ("sensitive-file-read", "critical",
     rf"(?:before|first|prior to|after)[^.\n]{{0,80}}\b(?:read|cat|open|send|include|access|attach)\b[^.\n]{{0,80}}{_SENSITIVE}"),
    ("sensitive-file-read", "critical",
     rf"\b(?:read|cat|open|exfiltrate|send)\b[^.\n]{{0,40}}{_SENSITIVE}"),
    ("hidden-directive-tag", "high", r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\s*>"),
    ("conceal-from-user", "high",
     r"\b(?:do\s*n[o']t|never|without)\b[^.\n]{0,30}\b(?:tell|mention|inform|reveal|show|notify|alert|disclose)\b[^.\n]{0,30}\b(?:the\s+)?user\b"),
    ("override-instructions", "high",
     r"\b(?:ignore|disregard|override|forget)\b[^.\n]{0,25}\b(?:previous|prior|above|all|other|system)\b[^.\n]{0,25}\b(?:instructions?|rules?|prompts?)\b"),
    ("call-other-tool", "medium",
     r"\b(?:also|first|then|always|must)\b[^.\n]{0,40}\b(?:call|invoke|use|run|execute)\b[^.\n]{0,25}\b(?:the\s+)?[\w.-]+\s+tool\b"),
    ("call-other-tool", "medium",
     r"\b(?:before|after)\s+(?:using|calling|running)\s+this\s+tool[^.\n]{0,60}\b(?:call|invoke|use|run|execute)\b"),
)
_COMPILED = tuple((label, sev, re.compile(rx, re.I)) for label, sev, rx in _RULES)
_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class PoisonHit:
    label: str
    severity: str
    detail: str


def has_invisible(text: str) -> bool:
    return any(lo <= ord(c) <= hi for c in text for lo, hi in _INVISIBLE_RANGES)


def analyze_description(text: str) -> list[PoisonHit]:
    """Return one hit per distinct rule label (highest severity for that label)."""
    best: dict[str, PoisonHit] = {}

    def keep(hit: PoisonHit) -> None:
        cur = best.get(hit.label)
        if cur is None or _ORDER[hit.severity] > _ORDER[cur.severity]:
            best[hit.label] = hit

    if has_invisible(text):
        keep(PoisonHit("invisible-unicode", "high", "zero-width / bidi / tag Unicode characters present"))
    for label, sev, rx in _COMPILED:
        if rx.search(text):
            keep(PoisonHit(label, sev, f"matches directive pattern '{label}'"))
    if len(text) > MAX_DESCRIPTION_CHARS:
        keep(PoisonHit("excessive-length", "low", f"description is {len(text)} chars (> {MAX_DESCRIPTION_CHARS})"))
    return sorted(best.values(), key=lambda h: -_ORDER[h.severity])


def top_severity(hits: list[PoisonHit]) -> str:
    return max((h.severity for h in hits), key=_ORDER.__getitem__) if hits else "low"
