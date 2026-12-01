"""
CWE family mapping.

Different scanners report different CWE IDs for the same underlying weakness
(e.g. Bandit emits CWE-89 for SQLi, Semgrep emits CWE-564, Snyk emits CWE-943).
We collapse them to a small set of canonical *families* so deduplication
can recognise cross-scanner duplicates.

Why families instead of full CWE → CWE remapping:
  • Stable: families rarely change; CWE additions are frequent.
  • Coarse-but-correct: triage UX cares about "this is SQLi", not the
    32-way taxonomy split underneath CWE-89.
  • Free: no external taxonomy service required.
"""

from __future__ import annotations

import re

# Family -> set of CWE IDs that should collapse into it.
# Ordered roughly by triage priority. Add to this map as new scanners surface
# CWE ids that don't already appear; tests in test/ guard against drift.
_FAMILY_TO_CWES: dict[str, set[str]] = {
    "injection.sql": {"CWE-89", "CWE-564", "CWE-943"},
    "injection.command": {"CWE-77", "CWE-78", "CWE-88"},
    "injection.code": {"CWE-94", "CWE-95", "CWE-1336"},
    "injection.ldap": {"CWE-90"},
    "injection.xpath": {"CWE-643"},
    "injection.template": {"CWE-1336", "CWE-94"},
    "xss": {"CWE-79", "CWE-80", "CWE-81", "CWE-83", "CWE-87"},
    "xxe": {"CWE-611", "CWE-827"},
    "ssrf": {"CWE-918"},
    "path_traversal": {"CWE-22", "CWE-23", "CWE-24", "CWE-36"},
    "open_redirect": {"CWE-601"},
    "deserialization": {"CWE-502"},
    "auth.broken": {"CWE-287", "CWE-306", "CWE-307", "CWE-798", "CWE-862"},
    "auth.session": {"CWE-384", "CWE-613", "CWE-384", "CWE-1004"},
    "auth.jwt": {"CWE-347", "CWE-345"},
    "authz.idor": {"CWE-639", "CWE-284", "CWE-285"},
    # Split by primitive: a weak hash and a weak PRNG on the same line are
    # two different defects with different fixes, so they must not dedup.
    "crypto.weak_cipher": {"CWE-326", "CWE-327", "CWE-780"},
    "crypto.weak_hash": {"CWE-328", "CWE-916", "CWE-759", "CWE-760"},
    "crypto.weak_random": {"CWE-330", "CWE-338", "CWE-335"},
    "crypto.hardcoded_key": {"CWE-321", "CWE-798"},
    "secrets.exposed": {"CWE-200", "CWE-532", "CWE-798", "CWE-259"},
    "csrf": {"CWE-352"},
    "cookie.insecure": {"CWE-614", "CWE-315", "CWE-539"},
    "trust_boundary": {"CWE-501"},
    "cors.misconfig": {"CWE-942", "CWE-346"},
    "headers.missing": {"CWE-1021", "CWE-693"},
    "input.validation": {"CWE-20", "CWE-1284"},
    "race_condition": {"CWE-362", "CWE-367", "CWE-820"},
    "resource.exhaustion": {"CWE-400", "CWE-770", "CWE-789"},
    "logging.sensitive": {"CWE-532", "CWE-209"},
    "supply_chain.cve": {"CWE-1104", "CWE-937"},
    "iac.misconfig": {"CWE-1004", "CWE-732"},
    "container.config": {"CWE-250", "CWE-269"},
    "transport.cleartext": {"CWE-319", "CWE-311", "CWE-312"},
    "tls.validation": {"CWE-295", "CWE-297"},
    "log_injection": {"CWE-117"},
    "file.insecure_temp": {"CWE-377", "CWE-379"},
    "redos": {"CWE-1333", "CWE-730"},
    "llm.prompt_injection": {"CWE-1426"},  # placeholder; CWE catalog is evolving
}

# Reverse index built once at import for O(1) lookups.
_CWE_TO_FAMILY: dict[str, str] = {
    cwe: family for family, cwes in _FAMILY_TO_CWES.items() for cwe in cwes
}


def canonical_cwe_family(cwe: str | None) -> str:
    """Return the family bucket for a CWE id.

    Falls back to a per-CWE family ('cwe.<id>') for unknown CWEs so that
    findings still group with themselves but don't bleed into unrelated
    findings. Empty/None input collapses to 'unclassified'.
    """
    normalised = normalise_cwe(cwe)
    if normalised is None:
        return "unclassified"
    return _CWE_TO_FAMILY.get(normalised, f"cwe.{normalised.lower()}")


_CWE_DIGITS_RE = re.compile(r"(?:CWE)?[-_ :]*0*(\d+)", re.IGNORECASE)


def normalise_cwe(value: object) -> str | None:
    """Canonicalise any scanner's CWE spelling to ``CWE-<n>``.

    Scanners disagree on format: Bandit emits ``89`` (int), Semgrep emits
    ``"CWE-89: Improper Neutralization ..."``, SecurityEval uses ``CWE-020``
    (zero-padded). Without this, identical weaknesses land in different
    families and both dedup and benchmark scoring silently miss them.
    """
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
        if value is None:
            return None
    match = _CWE_DIGITS_RE.match(str(value).strip())
    if not match:
        return None
    return f"CWE-{int(match.group(1))}"


def known_families() -> list[str]:
    """List the canonical families. Useful for UI filters and tests."""
    return sorted(_FAMILY_TO_CWES.keys())
