"""Authoritative ZAP plugin-id → canonical (title, CWE, OWASP) mapping.

ZAP's alert *name* is sometimes wrong or generic (e.g. a code-injection
finding surfaces under the "SQL Injection" plugin, and several plugins emit
``cweid`` 0). Keying off the stable numeric ``pluginid`` / ``alertRef`` lets
us report a consistent class and CWE regardless of the display name, and flag
when ZAP's own CWE disagrees with the plugin's true class.

Only the plugins FortKnoxx actually surfaces are mapped; anything unmapped
falls back to ZAP's own ``cweid`` and a name-based OWASP guess.
"""

from __future__ import annotations

# pluginid -> (canonical_type, cwe, owasp_category)
ZAP_PLUGIN_MAP: dict[str, tuple[str, str, str]] = {
    # --- injection family (active) ---
    "40018": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "40019": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "40020": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "40021": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "40022": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "40024": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "90018": ("SQL Injection", "CWE-89", "A03:2021 - Injection"),
    "90019": ("Server-Side Code Injection", "CWE-94", "A03:2021 - Injection"),
    "90020": ("Remote OS Command Injection", "CWE-78", "A03:2021 - Injection"),
    "40012": ("Cross Site Scripting (Reflected)", "CWE-79", "A03:2021 - Injection"),
    "40014": ("Cross Site Scripting (Persistent)", "CWE-79", "A03:2021 - Injection"),
    "40016": ("Cross Site Scripting (Persistent)", "CWE-79", "A03:2021 - Injection"),
    "40017": ("Cross Site Scripting (Persistent)", "CWE-79", "A03:2021 - Injection"),
    "40026": ("Cross Site Scripting (DOM Based)", "CWE-79", "A03:2021 - Injection"),
    "90021": ("XPath Injection", "CWE-643", "A03:2021 - Injection"),
    "90023": ("XML External Entity Attack", "CWE-611", "A05:2021 - Security Misconfiguration"),
    "90035": ("Server Side Template Injection", "CWE-1336", "A03:2021 - Injection"),
    "90036": ("Server Side Template Injection (Blind)", "CWE-1336", "A03:2021 - Injection"),
    "40003": ("CRLF Injection", "CWE-113", "A03:2021 - Injection"),
    # --- path / SSRF / redirect ---
    "6": ("Path Traversal", "CWE-22", "A01:2021 - Broken Access Control"),
    "7": ("Remote File Inclusion", "CWE-98", "A03:2021 - Injection"),
    "40003.1": ("Path Traversal", "CWE-22", "A01:2021 - Broken Access Control"),
    "40028": ("ELMAH Information Leak", "CWE-200", "A01:2021 - Broken Access Control"),
    "40042": ("Spring4Shell", "CWE-94", "A03:2021 - Injection"),
    "90034": ("Server Side Request Forgery", "CWE-918", "A10:2021 - Server-Side Request Forgery"),
    "20019": ("External Redirect", "CWE-601", "A01:2021 - Broken Access Control"),
    "10028": ("Open Redirect", "CWE-601", "A01:2021 - Broken Access Control"),
    # --- auth / session / crypto ---
    "10105": ("Weak Authentication Method", "CWE-287", "A07:2021 - Identification and Authentication Failures"),
    "10054": ("Cookie Without SameSite Attribute", "CWE-1275", "A05:2021 - Security Misconfiguration"),
    "10010": ("Cookie Without HttpOnly Flag", "CWE-1004", "A05:2021 - Security Misconfiguration"),
    "10011": ("Cookie Without Secure Flag", "CWE-614", "A05:2021 - Security Misconfiguration"),
    "90022": ("Application Error Disclosure", "CWE-550", "A05:2021 - Security Misconfiguration"),
    # --- misconfig / disclosure (kept as-is but normalised) ---
    "10038": ("Content Security Policy (CSP) Header Not Set", "CWE-693", "A05:2021 - Security Misconfiguration"),
    "10055": ("CSP", "CWE-693", "A05:2021 - Security Misconfiguration"),
    "10020": ("Missing Anti-clickjacking Header", "CWE-1021", "A05:2021 - Security Misconfiguration"),
    "10021": ("X-Content-Type-Options Header Missing", "CWE-693", "A05:2021 - Security Misconfiguration"),
    "10035": ("Strict-Transport-Security Header", "CWE-319", "A05:2021 - Security Misconfiguration"),
    "10098": ("Cross-Domain Misconfiguration", "CWE-264", "A05:2021 - Security Misconfiguration"),
    "10017": ("Cross-Domain JavaScript Source File Inclusion", "CWE-829", "A08:2021 - Software and Data Integrity Failures"),
    "10062": ("PII Disclosure", "CWE-359", "A04:2021 - Insecure Design"),
    "10096": ("Timestamp Disclosure", "CWE-200", "A01:2021 - Broken Access Control"),
    "10024": ("Information Disclosure - Sensitive Information in URL", "CWE-200", "A01:2021 - Broken Access Control"),
    "10025": ("Information Disclosure - Sensitive Information in HTTP Referrer", "CWE-200", "A01:2021 - Broken Access Control"),
    "10027": ("Information Disclosure - Suspicious Comments", "CWE-200", "A01:2021 - Broken Access Control"),
    "10037": ("Server Leaks Information via X-Powered-By", "CWE-497", "A05:2021 - Security Misconfiguration"),
    "10036": ("Server Leaks Version Information", "CWE-497", "A05:2021 - Security Misconfiguration"),
    "10202": ("Absence of Anti-CSRF Tokens", "CWE-352", "A01:2021 - Broken Access Control"),
    "90033": ("Loosely Scoped Cookie", "CWE-565", "A05:2021 - Security Misconfiguration"),
    "10094": ("Base64 Disclosure", "CWE-200", "A01:2021 - Broken Access Control"),
    # --- vulnerable components ---
    "10003": ("Vulnerable JS Library", "CWE-1395", "A06:2021 - Vulnerable and Outdated Components"),
}

# alertRef (e.g. "40012-1") falls back to its pluginid prefix.


def canonical_for_plugin(plugin_id: str | int | None, alert_ref: str | int | None = None
                         ) -> tuple[str, str, str] | None:
    """Return (type, cwe, owasp) for a ZAP plugin/alertRef, or None if unmapped."""
    for candidate in (alert_ref, plugin_id):
        if candidate in (None, ""):
            continue
        key = str(candidate)
        if key in ZAP_PLUGIN_MAP:
            return ZAP_PLUGIN_MAP[key]
        base = key.split("-", 1)[0].split(".", 1)[0]
        if base in ZAP_PLUGIN_MAP:
            return ZAP_PLUGIN_MAP[base]
    return None
