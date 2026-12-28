"""
osv-scanner — multi-ecosystem dependency vulnerability scanner.

Powered by Google's OSV.dev database. Single binary covers PyPI, npm,
Go, Maven, Cargo, RubyGems, NuGet, Packagist, and OS packages — broader
ecosystem coverage than pip-audit alone.

Install:
    brew install osv-scanner
    # or: go install github.com/google/osv-scanner/cmd/osv-scanner@v1
"""

import asyncio
import json
import logging
import os
import shutil
from typing import Dict, List

from utils import scanner_proc

logger = logging.getLogger(__name__)


_LEVELS = frozenset({"critical", "high", "moderate", "medium", "low"})


class OSVScanner:
    """Wrapper for the `osv-scanner` CLI."""

    def __init__(self) -> None:
        self.binary = shutil.which("osv-scanner")

    async def is_available(self) -> bool:
        return self.binary is not None

    async def scan(self, repo_path: str) -> List[Dict]:
        if not await self.is_available():
            logger.warning("osv-scanner not installed; skipping. Install: brew install osv-scanner")
            return []

        # Go call analysis (on by default) builds the repository's code.
        # --no-ignore: .gitignore hides tracked files.
        cmd = [self.binary, "--format", "json", "--recursive", "--no-call-analysis=go", "--no-ignore", repo_path]
        try:
            proc = await scanner_proc.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                needs_network=True, checkout=repo_path,
            )
            stdout, stderr = await proc.communicate()
        except OSError as exc:
            raise RuntimeError(f"osv-scanner failed: {exc}") from exc
        if not stdout.strip():
            # Exit 128 means "no package files found"; anything else writes a report.
            if proc.returncode != 128:
                raise RuntimeError(f"osv-scanner failed: {stderr.decode(errors='replace')[:300]}")
            return []
        try:
            payload = json.loads(stdout.decode())
        except json.JSONDecodeError as exc:
            raise RuntimeError("osv-scanner output was not JSON") from exc

        findings: List[Dict] = []
        for result in payload.get("results", []):
            source_path = _relative(result.get("source", {}).get("path", ""), repo_path)
            for pkg in result.get("packages", []):
                pkg_info = pkg.get("package", {})
                for vuln in pkg.get("vulnerabilities", []):
                    severity = _database_severity(vuln) or _max_severity(vuln.get("severity", []))
                    findings.append({
                        "id": vuln.get("id", "OSV-UNKNOWN"),
                        "title": vuln.get("summary", vuln.get("id", "OSV vulnerability")),
                        "description": vuln.get("details", ""),
                        "severity": severity,
                        "package": pkg_info.get("name"),
                        "ecosystem": pkg_info.get("ecosystem"),
                        "installed_version": pkg_info.get("version"),
                        "fixed_versions": _collect_fixed_versions(vuln),
                        "references": [r.get("url") for r in vuln.get("references", []) if r.get("url")],
                        "file_path": source_path,
                        "aliases": vuln.get("aliases", []),
                        "scanner": "osv-scanner",
                        "detected_by": "OSV-Scanner",
                        "category": "vulnerable-dependency",
                        "owasp_category": "A06",
                        "cve_id": _cve_id(vuln),
                        "advisory_ids": [vuln.get("id"), *vuln.get("aliases", [])],
                        **_named_functions(vuln, pkg_info.get("name")),
                        "code_snippet": f"{pkg_info.get('name')}@{pkg_info.get('version')}",
                        "line_start": 0,
                        "line_end": 0,
                    })
        return findings


def _relative(path: str, repo_path: str) -> str:
    """Path inside the repository; the checkout folder is deleted after the scan."""
    root, full = os.path.realpath(repo_path), os.path.realpath(path)
    return os.path.relpath(full, root) if path and full.startswith(root + os.sep) else path


def _cve_id(vuln: dict) -> str | None:
    """The CVE among the ids (needed for EPSS and CISA KEV), else the OSV id."""
    ids = [vuln.get("id"), *vuln.get("aliases", [])]
    return next((i for i in ids if i and i.startswith("CVE-")), vuln.get("id"))


def _database_severity(vuln: dict) -> str | None:
    """GitHub advisories state a severity; Go ones don't."""
    level = str((vuln.get("database_specific") or {}).get("severity") or "").lower()
    return {"moderate": "medium"}.get(level, level) if level in _LEVELS else None


def _max_severity(severity_list: List[Dict]) -> str:
    """Pull the highest CVSS score out of OSV's severity array; map to label."""
    score = 0.0
    for entry in severity_list:
        raw = entry.get("score", "")
        # CVSS vector starts with "CVSS:". Numeric scores come through OSV API.
        try:
            score = max(score, float(raw))
        except (TypeError, ValueError):
            continue
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "medium"


def _collect_fixed_versions(vuln: Dict) -> List[str]:
    fixed: List[str] = []
    for affected in vuln.get("affected", []):
        for r in affected.get("ranges", []):
            for event in r.get("events", []):
                if "fixed" in event:
                    fixed.append(event["fixed"])
    return fixed


def _named_functions(vuln: dict, package: str | None) -> dict:
    """Functions an advisory names as the flaw: ``ecosystem_specific.imports`` of PyPI advisories.

    Shape seen in the OSV database (6 of 27,453 PyPI records, December 2026):
    ``{"attribute": "loads", "modules": ["orjson"]}``.
    """
    symbols: list[str] = []
    modules: list[str] = []
    for affected in vuln.get("affected") or []:
        if (affected.get("package") or {}).get("name") != package:
            continue
        for entry in (affected.get("ecosystem_specific") or {}).get("imports") or []:
            names = [m for m in entry.get("modules") or [] if isinstance(m, str)] if isinstance(entry, dict) else []
            modules += names
            if isinstance(entry.get("attribute") if isinstance(entry, dict) else None, str):
                symbols += [f"{m}.{entry['attribute']}" for m in names]
    found = {"vulnerable_modules": sorted(set(modules)), "vulnerable_symbols": sorted(set(symbols))}
    return {key: value for key, value in found.items() if value}
