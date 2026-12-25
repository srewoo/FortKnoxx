"""OpenVEX: what is known about each vulnerable dependency, for the people who use the product.

Only a person's decision says "not affected". A scanner that found no call to
the vulnerable function is evidence, not proof, so that stays "under
investigation" with the evidence in the notes. Spec: https://github.com/openvex/spec
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from engines.triage.advisories import advisory_ids, is_dependency, package_of, primary_id
from services.finding_triage import settled_status

_CONTEXT = "https://openvex.dev/ns/v0.2.0"
_ECOSYSTEMS = {"npm": "npm", "pypi": "pypi", "python": "pypi", "pip": "pypi", "go": "golang", "gomod": "golang",
               "maven": "maven", "java": "maven", "gem": "gem", "rubygems": "gem", "cargo": "cargo",
               "crates.io": "cargo", "nuget": "nuget", "composer": "composer", "packagist": "composer"}  # fmt: skip
_MANIFESTS = {"package-lock.json": "npm", "yarn.lock": "npm", "package.json": "npm", "pnpm-lock.yaml": "npm",
              "go.mod": "golang", "go.sum": "golang", "requirements.txt": "pypi", "poetry.lock": "pypi",
              "Pipfile.lock": "pypi", "pom.xml": "maven", "Cargo.lock": "cargo", "Gemfile.lock": "gem",
              "composer.lock": "composer"}  # fmt: skip


def package_url(finding: dict[str, Any]) -> str:
    name, version = package_of(finding)
    kind = _ECOSYSTEMS.get(str(finding.get("ecosystem") or "").lower())
    kind = kind or _MANIFESTS.get(str(finding.get("file_path") or "").rsplit("/", 1)[-1], "generic")
    if kind == "maven":
        name = name.replace(":", "/")
    return f"pkg:{kind}/{quote(name, safe='/')}" + (f"@{quote(version)}" if version else "")


def _status(finding: dict[str, Any]) -> dict[str, str]:
    status, reason = settled_status(finding), str(finding.get("triage_reason") or "")
    if status == "false_positive":
        return {"status": "not_affected", "impact_statement": reason or "Reviewed and rejected"}
    if status == "resolved":
        return {"status": "fixed"}
    if status in ("confirmed", "remediation", "accepted_risk"):
        fixed = finding.get("fixed_version")
        return {
            "status": "affected",
            "action_statement": f"Update to {fixed}" if fixed else reason or "Being handled",
        }
    if finding.get("reachable") is False:
        return {
            "status": "under_investigation",
            "status_notes": "No call to the vulnerable function was found",
        }
    return {"status": "under_investigation"}


def export(
    findings: Iterable[dict[str, Any]], *, document_id: str, author: str = "FortKnoxx"
) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    statements = []
    for finding in findings:
        ids = advisory_ids(finding)
        name = primary_id(ids)
        if not is_dependency(finding) or not name:
            continue
        vulnerability: dict[str, Any] = {"name": name}
        if aliases := sorted(set(ids) - {name}):
            vulnerability["aliases"] = aliases
        product = {"@id": package_url(finding)}
        statements.append({"vulnerability": vulnerability, "products": [product], **_status(finding)})
    return {
        "@context": _CONTEXT,
        "@id": document_id,
        "author": author,
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }
