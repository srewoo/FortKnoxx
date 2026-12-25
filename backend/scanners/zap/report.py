"""Turn ZAP's JSON report into findings.

ZAP lists each alert with the places it was seen. Two kinds are told apart:

* an alert ZAP proved by sending something (an instance with an ``attack``)
  is one finding per place: each is a separate hole to close;
* an alert ZAP only observed (a missing header, a permissive CORS answer, a
  version banner) is one setting, wherever it shows. It becomes ONE finding
  per parameter (cookie or header name) that lists the addresses, not one
  finding per page.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .plugin_map import canonical_for_plugin

logger = logging.getLogger(__name__)

# Risk → severity mapping (ZAP riskcode 0..3).
_RISK_TO_SEVERITY = {"3": "high", "2": "medium", "1": "low", "0": "info"}
MAX_INSTANCES = 5
MAX_LISTED = 20


class ReportError(ValueError):
    """There is no report, or it cannot be read: nothing is known about the run's findings."""


def load_report(report_path: Path) -> dict[str, Any]:
    try:
        data = json.loads(report_path.read_text())
    except FileNotFoundError as exc:
        raise ReportError("ZAP wrote no report") from exc
    except (OSError, ValueError) as exc:
        raise ReportError("ZAP's report could not be read") from exc
    if not isinstance(data, dict) or not isinstance(data.get("site"), list):
        raise ReportError("ZAP's report could not be read")
    return data


def findings_from(data: dict[str, Any], cap: int = MAX_INSTANCES) -> tuple[list[dict], list[str]]:
    """The findings, and a note for every alert whose attacked places were cut to ``cap`` (0: no cap)."""
    findings: list[dict] = []
    notes: list[str] = []
    for site in data["site"]:
        for alert in site.get("alerts", []):
            found, note = _alert_findings(alert, cap)
            findings += found
            notes += [note] if note else []
    logger.info("ZAP DAST produced %d findings", len(findings))
    return findings, notes


def parse_report(report_path: Path) -> list[dict]:
    try:
        return findings_from(load_report(report_path))[0]
    except ReportError as exc:
        logger.error("%s: %s", exc, report_path)
        return []


def _alert_findings(alert: dict[str, Any], cap: int) -> tuple[list[dict], str]:
    instances = alert.get("instances", [])
    attacked = [i for i in instances if (i.get("attack") or "").strip()]
    findings = [_finding(alert, inst) for inst in attacked[: cap or None]]
    note = ""
    if len(findings) < len(attacked):
        note = (
            f"{alert.get('name', 'Unknown')}: ZAP attacked {len(attacked)} places successfully and "
            f"{len(findings)} are reported as findings (FORTKNOXX_ZAP_MAX_INSTANCES)."
        )
        _list_addresses(findings[0], alert, attacked, attacked=True)
    by_param: dict[str, list[dict[str, Any]]] = {}  # two cookies without a flag are two things to fix
    for inst in instances:
        if inst not in attacked:
            by_param.setdefault(inst.get("param") or "", []).append(inst)
    return findings + [_observed(alert, group) for _, group in sorted(by_param.items())], note


def _list_addresses(
    finding: dict, alert: dict[str, Any], instances: list[dict[str, Any]], *, attacked: bool = False
) -> None:
    """Put every place on one finding, so none is lost to the cap or to merging.

    Attacked places differ by parameter too: each is a hole of its own, so the parameter is named.
    """
    ordered = sorted(instances, key=lambda i: (_endpoint(_url(i, alert)), _url(i, alert)))
    seen = list(dict.fromkeys(_place(i, alert, with_param=attacked) for i in ordered))
    count = len(instances) if attacked else len(seen)
    if count > 1:
        finding["affected_urls"] = seen[:MAX_LISTED]
        finding["occurrences"] = count
        more = f" and {len(seen) - MAX_LISTED} more" if len(seen) > MAX_LISTED else ""
        noun = "places" if attacked else "addresses"
        listed = f"Seen at {count} {noun}: {', '.join(seen[:MAX_LISTED])}{more}"
        finding["description"] = f"{finding['description']}\n\n{listed}".strip()


def _place(inst: dict[str, Any], alert: dict[str, Any], *, with_param: bool) -> str:
    place = f"{(inst.get('method') or 'GET').upper()} {_endpoint(_url(inst, alert))}"
    param = inst.get("param") if with_param else ""
    return f"{place} [{param}]" if param else place


def _observed(alert: dict[str, Any], instances: list[dict[str, Any]]) -> dict:
    """One finding for a setting seen at several addresses; it names the first and lists them all."""
    ordered = sorted(instances, key=lambda i: (_endpoint(_url(i, alert)), _url(i, alert)))
    first = _finding(alert, ordered[0])
    _list_addresses(first, alert, ordered)
    return first


def _url(inst: dict[str, Any], alert: dict[str, Any]) -> str:
    return inst.get("uri") or inst.get("url") or alert.get("url") or ""


def _finding(alert: dict[str, Any], inst: dict[str, Any]) -> dict:
    # Feature 5: trust the plugin id over the (sometimes wrong/generic)
    # alert name and ZAP's occasionally-zero cweid.
    canonical = canonical_for_plugin(alert.get("pluginid"), alert.get("alertRef"))
    zap_cwe = _normalise_cwe(alert.get("cweid"))
    if canonical:
        vuln_type, cwe, owasp = canonical
        corrected = zap_cwe is not None and zap_cwe != cwe
    else:
        vuln_type, cwe, owasp = (alert.get("alert", "web_vulnerability"), zap_cwe, _alert_to_owasp(alert))
        corrected = False
    url = _url(inst, alert)
    return {
        "title": alert.get("name", "Unknown"),
        "description": alert.get("desc", ""),
        "severity": _RISK_TO_SEVERITY.get(str(alert.get("riskcode", "0")), "info"),
        # `file_path` carries the URL path so the triage fingerprint collapses
        # with Nuclei / Schemathesis findings on the same endpoint+CWE.
        "file_path": _endpoint(url),
        "url": url,
        "method": (inst.get("method") or "GET").upper(),
        "param": inst.get("param") or "",
        "line_start": 1,
        "line_end": 1,
        "detected_by": "zap_dast",
        "category": "DAST",
        "type": vuln_type,
        "cwe": cwe,
        "cwe_id": cwe,
        "zap_plugin_id": str(alert.get("pluginid") or ""),
        "cwe_corrected_from": zap_cwe if corrected else None,
        "owasp_category": owasp,
        "confidence": alert.get("confidence", "Medium"),
        "solution": alert.get("solution", ""),
        "reference": alert.get("reference", ""),
        "evidence": (inst.get("evidence") or "")[:200],
    }


def _endpoint(url: str) -> str:
    """Strip scheme+host so URLs from different scanners normalise."""
    if not url:
        return ""
    return (urlparse(url).path or "/").rstrip("/") or "/"


def _normalise_cwe(value: Any) -> str | None:
    if value in (None, "", "-1", -1, "0", 0):
        return None
    from engines.triage.cwe_map import normalise_cwe

    return normalise_cwe(value)


def _alert_to_owasp(alert: dict) -> str:
    name = (alert.get("name") or "").lower()
    table = (
        ("sql", "A03:2021 - Injection"),
        ("xss", "A03:2021 - Injection"),
        ("injection", "A03:2021 - Injection"),
        ("ssrf", "A10:2021 - Server-Side Request Forgery"),
        ("authentication", "A07:2021 - Identification and Authentication Failures"),
        ("session", "A07:2021 - Identification and Authentication Failures"),
        ("access control", "A01:2021 - Broken Access Control"),
        ("authorization", "A01:2021 - Broken Access Control"),
        ("csrf", "A01:2021 - Broken Access Control"),
        ("cryptographic", "A02:2021 - Cryptographic Failures"),
        ("ssl", "A02:2021 - Cryptographic Failures"),
        ("tls", "A02:2021 - Cryptographic Failures"),
        ("logging", "A09:2021 - Security Logging and Monitoring Failures"),
        ("component", "A06:2021 - Vulnerable and Outdated Components"),
    )
    for needle, owasp in table:
        if needle in name:
            return owasp
    return "A05:2021 - Security Misconfiguration"
