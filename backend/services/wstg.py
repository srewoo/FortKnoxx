"""OWASP Web Security Testing Guide (WSTG) v4.2 mapping & coverage matrix."""

from __future__ import annotations

from typing import Any

WSTG_CATEGORIES: dict[str, str] = {
    "WSTG-INFO": "Information Gathering",
    "WSTG-CONF": "Configuration & Deployment Management",
    "WSTG-IDNT": "Identity Management",
    "WSTG-ATHN": "Authentication",
    "WSTG-ATHZ": "Authorization",
    "WSTG-SESS": "Session Management",
    "WSTG-INPV": "Input Validation",
    "WSTG-ERRH": "Error Handling",
    "WSTG-CRYP": "Weak Cryptography",
    "WSTG-BUSL": "Business Logic",
    "WSTG-CLNT": "Client-Side Testing",
    "WSTG-APIT": "API Testing",
}


def map_finding_to_wstg(finding: dict[str, Any]) -> str:
    """Return a canonical `WSTG-*` test ID for a finding."""
    if finding.get("wstg_id"):
        return str(finding["wstg_id"])

    cat = str(finding.get("category", "")).lower()
    owasp = str(finding.get("owasp_category", "")).upper()
    cwe = str(finding.get("cwe", "")).upper()

    if "cors" in cat or cwe == "CWE-942":
        return "WSTG-CLNT-07"
    if "cswsh" in cat or cwe == "CWE-346":
        return "WSTG-CLNT-10"
    if "graphql" in cat or "api" in cat:
        return "WSTG-APIT-01"
    if "unauthenticated" in cat or "idor" in cat or "cross-tenant" in cat or cwe in {"CWE-306", "CWE-639"}:
        return "WSTG-ATHZ-02"
    if "security-headers" in cat or "yaml-dsl" in cat:
        return "WSTG-CONF-07"
    if "secret" in cat or cwe in {"CWE-798", "CWE-259"}:
        return "WSTG-ATHN-06"
    if "sqli" in cat or "xss" in cat or "injection" in cat or cwe in {"CWE-89", "CWE-79", "CWE-78"}:
        return "WSTG-INPV-01"
    if "crypto" in cat or cwe in {"CWE-319", "CWE-327"}:
        return "WSTG-CRYP-01"

    owasp_fallback = {
        "A01": "WSTG-ATHZ-01",
        "A02": "WSTG-CRYP-01",
        "A03": "WSTG-INPV-01",
        "A04": "WSTG-BUSL-01",
        "A05": "WSTG-CONF-01",
        "A07": "WSTG-ATHN-01",
    }
    return owasp_fallback.get(owasp, "WSTG-INFO-01")


def build_wstg_coverage(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Annotate findings with `wstg_id` and compute WSTG category coverage %."""
    wstg_ids: set[str] = set()
    covered_categories: set[str] = set()

    for f in findings:
        wid = map_finding_to_wstg(f)
        f.setdefault("wstg_id", wid)
        wstg_ids.add(wid)
        prefix = "-".join(wid.split("-")[:2])
        if prefix in WSTG_CATEGORIES:
            covered_categories.add(prefix)

    total = len(WSTG_CATEGORIES)
    pct = round((len(covered_categories) / total) * 100.0, 1) if total else 0.0
    return {
        "total_categories": total,
        "covered_count": len(covered_categories),
        "coverage_pct": pct,
        "covered_categories": sorted(covered_categories),
        "wstg_ids": sorted(wstg_ids),
    }
