"""Turn ``snyk test --json`` output into findings: one per package and advisory."""

from __future__ import annotations

from typing import Any

from scanners.problems import scan_problem


def _description(vuln: dict[str, Any], paths: int) -> str:
    text = vuln.get("description") or vuln.get("title") or ""
    if vuln.get("fixedIn"):
        text += f"\n\nFixed in: {', '.join(vuln['fixedIn'])}"
    if paths > 1:
        text += f"\nReached through {paths} dependency paths."
    return text


def parse_project(project: dict[str, Any]) -> list[dict[str, Any]]:
    """Snyk repeats a vulnerability for every dependency path; those are one finding."""
    by_key: dict[tuple, list[dict[str, Any]]] = {}
    for vuln in project.get("vulnerabilities") or []:
        by_key.setdefault((vuln.get("id"), vuln.get("packageName"), vuln.get("version")), []).append(vuln)

    findings = []
    for vulns in by_key.values():
        vuln = vulns[0]
        identifiers = vuln.get("identifiers") or {}
        ids = [i for kind, values in identifiers.items() if kind != "CWE" for i in values or []]
        name, version = vuln.get("packageName") or "Unknown", vuln.get("version") or ""
        findings.append(
            {
                "title": f"Vulnerable dependency: {name}@{version}: {vuln.get('title') or vuln.get('id')}",
                "description": _description(vuln, len(vulns)),
                "severity": str(vuln.get("severity") or "medium").lower(),
                "file_path": project.get("displayTargetFile") or project.get("targetFile") or "unknown",
                "line_start": 0,
                "line_end": 0,
                "code_snippet": f"{name}@{version}",
                "detected_by": "snyk",
                "category": "vulnerable-dependency",
                "owasp_category": "A06",
                "advisory_ids": ids,
                "cve_id": next((i for i in ids if i.startswith("CVE-")), None),
                "cwe": next(iter(identifiers.get("CWE") or []), ""),
                "package": name,
                "installed_version": version,
                "fixed_version": ", ".join(vuln.get("fixedIn") or []) or None,
                "cvss_score": vuln.get("cvssScore") or None,
                "exploit_maturity": vuln.get("exploit", ""),
            }
        )
    return findings


def parse_output(data: Any) -> list[dict[str, Any]]:
    """Raises if Snyk reported an error, so the scan records a failed scanner instead of a clean one."""
    projects = data if isinstance(data, list) else [data]
    if projects and all(p.get("error") and "vulnerabilities" not in p for p in projects):
        raise RuntimeError(f"Snyk failed: {str(projects[0]['error'])[:300]}")
    for project in projects:
        if project.get("error") and "vulnerabilities" not in project:
            name = project.get("displayTargetFile") or project.get("path") or "one project"
            scan_problem(f"Snyk could not check {name}: {str(project['error'])[:200]}")
    return [f for project in projects for f in parse_project(project)]
