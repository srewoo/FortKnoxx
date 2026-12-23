"""How sure are we that a "hard-coded secret" is one? Sets severity and review tier.

* verified by TruffleHog, a known provider format, or a private key -> critical
* a random-looking value, or a password a person made up           -> high
* anything else is a match on a variable name                       -> needs review, at most medium
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from .advisories import SEVERITY_ORDER
from .placeholder_secrets import is_secret_finding, source_lines, string_values

_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PROVIDER_KEY = re.compile(
    r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{50,}\b|\bglpat-[\w-]{20,}"
    r"|\bxox[abprs]-[\w-]{20,}|\b[sr]k_live_[A-Za-z0-9]{20,}\b|\bAIza[\w-]{35}\b|\bsk-(ant-|proj-)?[\w-]{32,}"
)
# An inlined font or image: any key pattern turns up in it by chance.
_EMBEDDED_DATA = re.compile(r"[A-Za-z0-9+/=]{2000,}")
_GENERIC_RULES = ("generic", "")
# DB_PASSWORD = "Summer2024!"; not passwordEncoder = "..."
_NAME_BEFORE = r"(?:passw(?:or)?d|pwd|passphrase)(?:_\w+|\d+)?"
_PASSWORD = re.compile(_NAME_BEFORE + r"[\"'`]?\s*(?::=|=>|[:=,])\s*(?:\"([^\"\s]+)\"|'([^'\s]+)')", re.I)
# The same without quotes, which only configuration files allow
_BARE_PASSWORD = re.compile(_NAME_BEFORE + r"\s*[:=]\s*([^\"'\s]+)\s*$", re.I | re.M)
_CONFIG_FILE = re.compile(r"(^|/)\.env[^/]*$|\.(env|ya?ml|properties|ini|conf|cfg|toml)$", re.I)
_URL_PASSWORD = re.compile(r"\b[a-z][\w+.-]*://[^\s:/@\"']*:([^\s@/\"']+)@([\w.-]+)", re.I)
# What examples and local set-ups use
_WEAK_WORDS = frozenset(
    (
        "pass password passwd pwd user username secret admin root postgres mysql mongo guest test "
        "example changeme dummy fake placeholder redacted your"
    ).split()
)
_LOCAL_HOST = re.compile(
    r"^(localhost|127\.|0\.0\.0\.0|db$|host(name)?$)|(^|\.)example\.(com|org|net)$", re.I
)
_HINT = "matched on a variable name; the value doesn't look like a real secret"
_HINT_UNVERIFIED = "looks like a key, but the provider did not accept it"


def looks_random(value: str) -> bool:
    """True for generated values: long, mixed characters, high entropy, not words."""
    text = value.strip()
    if len(text) < 16 or re.search(r"\s|://|\$\{|%s", text):
        return False
    if not (re.search(r"\d", text) and re.search(r"[A-Za-z]", text)):
        return False
    entropy = -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())
    return entropy >= 3.3


def _is_chosen(value: str) -> bool:
    """A password a person made up: three kinds of characters, and not code or a template."""
    if len(value) < 8 or re.search(r"[$%]?[{(<\[]|^[$%@/.]|://", value):
        return False
    kinds = (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s\-.]")
    return sum(bool(re.search(kind, value)) for kind in kinds) >= 3


def has_password(text: str, path: str = "") -> bool:
    """True if ``text`` sets a password that looks like one in use, by name or inside a URL."""
    values = [a or b for a, b in _PASSWORD.findall(text)]
    if _CONFIG_FILE.search(path):
        values += _BARE_PASSWORD.findall(text)
    if any(_is_chosen(value) for value in values):
        return True
    for value, host in _URL_PASSWORD.findall(text):
        is_weak = {w.lower() for w in re.findall(r"[A-Za-z]+", value)} <= _WEAK_WORDS
        if (
            len(value) >= 6
            and not re.search(r"[${<%]", value)
            and not is_weak
            and not _LOCAL_HOST.search(host)
        ):
            return True
    return False


def _set(finding: dict[str, Any], severity: str, hint: str | None = None) -> None:
    if finding.get("severity") != severity:
        finding["original_severity"] = finding.get("severity")
    finding["severity"] = severity
    if hint:
        finding["review_hint"] = hint


def _known_format(finding: dict[str, Any], text: str) -> bool:
    if finding.get("known_format") or _PRIVATE_KEY.search(text) or _PROVIDER_KEY.search(text):
        return True
    rule = str(finding.get("rule_id") or "").lower()
    return finding.get("detected_by") == "Gitleaks" and not any(
        rule.startswith(g) if g else not rule for g in _GENERIC_RULES
    )


def secret_format(secret: str) -> dict[str, bool]:
    """What the full value shows; a finding only keeps a redacted one."""
    return {
        "private_key": bool(_PRIVATE_KEY.search(secret)),
        "known_format": bool(_PRIVATE_KEY.search(secret) or _PROVIDER_KEY.search(secret)),
    }


def grade_secrets(findings: list[dict[str, Any]], repo_path: str) -> None:
    """Grade secret findings in place."""
    for finding in findings:
        if not is_secret_finding(finding):
            continue
        source = source_lines(finding, repo_path)
        text = source[1] if source else str(finding.get("code_snippet") or "")
        text = _EMBEDDED_DATA.sub("", text)
        # No (or unreadable) quotes, as in .env and YAML files: look at every word.
        values = [value for value, _ in string_values(text) or []] or re.findall(r"[^\s\"'`=:,]+", text)
        old = finding.get("in_history")
        known = _known_format(finding, text)
        if finding.get("verified") or finding.get("private_key") or (known and not old):
            _set(finding, "critical")
        elif old and known and finding.get("verification_failed"):
            _set(finding, "high")
        elif old and finding.get("verification_failed"):
            _set(finding, "medium", "an old key; nobody could check whether it still works")
        elif finding.get("verification_failed"):
            _set(finding, "high")  # nobody could check the key, so it may well work
        elif finding.get("detected_by") == "TruffleHog":
            _set(finding, "medium", _HINT_UNVERIFIED)
        elif any(looks_random(v) for v in values) or finding.get("detected_by") == "Gitleaks":
            _set(finding, "high")  # Gitleaks' generic rule already requires high entropy
        elif has_password(text, str(finding.get("file_path") or "")):
            _set(finding, "high")
        elif source is not None:
            current = str(finding.get("severity") or "medium").lower()
            _set(finding, current if current in SEVERITY_ORDER[:3] else "medium", _HINT)
