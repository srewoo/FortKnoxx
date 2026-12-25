"""
SARIF 2.1.0 exporter.

SARIF (Static Analysis Results Interchange Format) is the standard
format consumed by GitHub Code Scanning, GitLab, Sonar, and most major
IDEs. Producing SARIF lets every FortKnoxx scanner light up in those
tools without per-vendor adapters.

Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from engines.triage.evidence_level import evidence_level
from exporters.sarif_uri import artifact_uri, web_link
from services.scan_state import REPOSITORY_IGNORE_FILE, ignore_file_notes
from utils.checkout_links import REASON as LINKS_REMOVED

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEV_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
# What GitHub code scanning ranks rules by, for findings without a CVSS score.
_SEV_TO_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0, "info": 0.0}


def export(
    findings: Iterable[Any], tool_name: str = "FortKnoxx", scan: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Build a SARIF log from any iterable of finding-like objects.

    Findings can be dicts (the new scanner-wrapper format) or dataclass
    instances exposing similar attributes; we read fields defensively
    via :func:`_get`.
    """
    rules: dict[str, dict[str, Any]] = {}
    scores: dict[str, float] = {}
    results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = _rule_id(finding)
        rules.setdefault(rule_id, _rule(finding, rule_id))
        scores[rule_id] = max(scores.get(rule_id, 0.0), _score(finding))
        results.append(_result(finding, rule_id))
    for rule_id, rule in rules.items():
        rule["properties"]["security-severity"] = f"{scores[rule_id]:.1f}"
    driver = {
        "name": tool_name,
        "informationUri": "https://github.com/fortknoxx",
        "rules": list(rules.values()),
    }
    run = {"tool": {"driver": driver}, "results": results, **_run_details(scan)}
    return _encodable({"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]})


def _encodable(value: Any) -> Any:
    """Lone surrogates from a file name or response body cannot be written as UTF-8."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {_encodable(k): _encodable(v) for k, v in value.items()}
    return [_encodable(v) for v in value] if isinstance(value, list) else value


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _rule_id(f: Any) -> str:
    """The scanner's rule: all findings of one kind must share it."""
    for key in ("rule_id", "test_id", "cve_id", "category", "id", "finding_id"):
        if value := _get(f, key):
            return str(value)
    return "FORTKNOXX-UNKNOWN"


def _severity(f: Any) -> str:
    severity = str(_get(f, "severity") or "medium").lower()
    return severity if severity in _SEV_TO_LEVEL else "medium"


def _score(f: Any) -> float:
    cvss = _get(f, "cvss_score")
    if isinstance(cvss, int | float) and 0 < cvss <= 10:
        return float(cvss)
    return _SEV_TO_SCORE[_severity(f)]


def _scanner(f: Any) -> str:
    return str(_get(f, "scanner") or _get(f, "detected_by") or "external")


def _rule(f: Any, rule_id: str) -> dict[str, Any]:
    refs = _get(f, "references")
    link = next(filter(None, map(web_link, refs if isinstance(refs, list) else [])), None)
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": str(_get(f, "title") or rule_id)},
        "fullDescription": {"text": str(_get(f, "description") or "")},
        # Left out, never null: a null here fails the schema for the whole file.
        **({"helpUri": link} if link else {}),
        "properties": {"scanner": _scanner(f)},
    }


def _result(f: Any, rule_id: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": _SEV_TO_LEVEL[_severity(f)],
        "message": {"text": str(_get(f, "description") or _get(f, "title") or rule_id)},
        "properties": {
            "severity": _severity(f),
            "evidence": evidence_level(f) if isinstance(f, dict) else None,
            "scanner": _scanner(f),
            **{
                key: _get(f, key)
                for key in ("package", "ecosystem", "installed_version", "fixed_version", "cve_id", "cvss_score")
            },
        },
    }
    if locations := _locations(f):
        result["locations"] = locations
    # Lets the reader recognise a finding after code above it moved.
    if fingerprint := _get(f, "fingerprint"):
        result["partialFingerprints"] = {"fortknoxx/v1": str(fingerprint)}
    return result


def _run_details(scan: dict[str, Any] | None) -> dict[str, Any]:
    """Says when a scan was incomplete, so an empty result isn't mistaken for a clean one."""
    if not scan:
        return {}
    problems = [
        {
            "level": "note" if r.get("reason") == LINKS_REMOVED else "error",
            "message": {"text": f"{r.get('scanner')}: {r.get('detail') or r.get('reason')}"},
        }
        for r in scan.get("status_reasons") or []
        if r.get("reason") != REPOSITORY_IGNORE_FILE
    ] + [{"level": "note", "message": {"text": sentence}} for sentence in ignore_file_notes(scan)]
    invocation: dict[str, Any] = {"executionSuccessful": scan.get("status") == "completed"}
    if problems:
        invocation["toolExecutionNotifications"] = problems
    return {"invocations": [invocation]}


def _locations(f: Any) -> list[dict[str, Any]]:
    uri = artifact_uri(_get(f, "file_path")) or artifact_uri(_get(f, "url"))
    if not uri:
        return []
    line = _get(f, "line_start") or _get(f, "line")
    # isdigit() also accepts characters int() rejects, and int() refuses very long numbers.
    line = int(line) if str(line).isdecimal() and len(str(line)) <= 9 else 0
    region = {"region": {"startLine": line}} if line > 0 else {}
    return [{"physicalLocation": {"artifactLocation": {"uri": uri}, **region}}]
