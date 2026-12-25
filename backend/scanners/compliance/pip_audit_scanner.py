"""
pip-audit Scanner - Python Package Vulnerability Auditing
License: Apache-2.0 (Free, Open Source)
Installation: pip install pip-audit

To resolve versions, pip-audit installs packages, and that runs code the scanned
repository chooses (setup.py, build back ends, its own package index). So only
requirements with an exact version are checked, copied into a file of our own.
"""

import asyncio
import logging
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Dict, List

from scanners.problems import cap, json_of, scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)

_PINNED = re.compile(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*===?\s*([\w.!+-]+)\s*(?:[;#\\].*|--hash.*)?$")
_REQUIREMENT = re.compile(r"^[A-Za-z0-9][\w.-]*\s*(\[|[<>=!~;@#]|$)")


def split_pinned(lines: List[str]) -> tuple[List[str], int]:
    """``(name==version of the pinned ones, how many have no exact version)``."""
    pinned: Dict[str, str] = {}
    others = 0
    for line in (raw.strip() for raw in lines):
        if match := _PINNED.match(line):
            # pip-audit refuses a package that is listed twice
            pinned.setdefault(
                re.sub(r"[-_.]+", "-", match.group(1)).lower(), f"{match.group(1)}=={match.group(2)}"
            )
        elif _REQUIREMENT.match(line):
            others += 1
    return list(pinned.values()), others


def _requirements_of(path: Path) -> List[str]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if path.name != "pyproject.toml":
        return text.splitlines()
    return list((tomllib.loads(text).get("project") or {}).get("dependencies") or [])


class PipAuditScanner:
    """
    pip-audit scanner for Python package vulnerability detection.

    Checks pinned requirements against the PyPI Advisory Database and OSV.
    """

    def __init__(self):
        self.tool_path = shutil.which("pip-audit")

    async def is_available(self) -> bool:
        """Check if pip-audit is installed"""
        return self.tool_path is not None

    async def scan(self, repo_path: str) -> List[Dict]:
        """Run pip-audit on the requirement files of the repository."""
        if not await self.is_available():
            logger.warning("pip-audit not available, skipping scan")
            return []

        repo = Path(repo_path)
        patterns = ("requirements*.txt", "requirements/*.txt", "pyproject.toml")
        files = sorted({path for pattern in patterns for path in repo.rglob(pattern)})
        results: List[Dict] = []
        unpinned = 0
        for path in cap(files, 45, "pip-audit"):
            try:
                pinned, others = split_pinned(_requirements_of(path))
                unpinned += others
                if pinned:
                    results += self._parse_results(
                        await asyncio.to_thread(self._audit, pinned), path, repo_path
                    )
            except subprocess.TimeoutExpired:
                scan_problem(f"pip-audit timed out for {path.relative_to(repo)}")
            except (OSError, ValueError) as e:
                scan_problem(f"pip-audit error for {path.relative_to(repo)}: {e}")
        if unpinned:
            scan_problem(f"pip-audit did not check {unpinned} requirements that have no exact version")
        return results

    def _audit(self, pinned: List[str]) -> Dict:
        with tempfile.TemporaryDirectory(prefix="fkx-pip-audit-") as work:
            requirements = Path(work) / "requirements.txt"
            requirements.write_text("\n".join(pinned) + "\n", encoding="utf-8")
            cmd = [
                self.tool_path,
                "--requirement", str(requirements),
                "--no-deps", "--disable-pip",
                "--format", "json",
                "--progress-spinner", "off",
            ]  # fmt: skip
            result = scanner_proc.run(
                cmd, capture_output=True, text=True, timeout=300, cwd=work, needs_network=True, writable=[work]
            )
        # Exit 1 means vulnerabilities were found.
        return json_of(result, "pip-audit", ok=(0, 1)) or {}

    def _parse_results(self, data: Dict, source_file: Path, repo_path: str) -> List[Dict]:
        """Parse pip-audit JSON output"""
        results = []

        # Get relative path
        file_path = str(source_file)
        if file_path.startswith(repo_path):
            file_path = file_path[len(repo_path) :].lstrip("/")

        dependencies = data.get("dependencies", [])
        for dep in dependencies:
            vulns = dep.get("vulns", [])
            for vuln in vulns:
                # Determine severity from CVSS or aliases
                severity = self._determine_severity(vuln)

                result = {
                    "file_path": file_path,
                    "line_start": 0,
                    "line_end": 0,
                    "severity": severity,
                    "category": "vulnerable-dependency",
                    "owasp_category": "A06",  # Vulnerable and Outdated Components
                    "title": f"Vulnerable Package: {dep.get('name', 'unknown')} {dep.get('version', '')}",
                    "description": f"{vuln.get('id', 'Unknown')}: {vuln.get('description', 'No description available')}",
                    "code_snippet": f"{dep.get('name', '')}=={dep.get('version', '')}",
                    "detected_by": "pip-audit",
                    "cve": vuln.get("id", ""),
                    "cwe": "",
                    "cvss_score": None,
                    "package_name": dep.get("name", ""),
                    "package_version": dep.get("version", ""),
                    "fixed_versions": vuln.get("fix_versions", []),
                    "aliases": vuln.get("aliases", []),
                }

                results.append(result)

        return results

    def _determine_severity(self, vuln: Dict) -> str:
        """Determine severity from vulnerability data"""
        vuln_id = vuln.get("id", "").upper()

        # Check aliases for CVSS info
        aliases = vuln.get("aliases", [])
        for alias in aliases:
            if alias.startswith("CVE-"):
                # Could look up CVSS here if needed
                pass

        # Default severity based on vulnerability ID prefix
        if "CRITICAL" in vuln.get("description", "").upper():
            return "critical"
        elif vuln_id.startswith("PYSEC-"):
            return "high"  # PYSEC vulnerabilities are usually significant
        elif vuln_id.startswith("GHSA-"):
            return "high"
        elif vuln_id.startswith("CVE-"):
            return "high"

        return "medium"

    def get_audit_summary(self, findings: List[Dict]) -> Dict:
        """Generate a summary of the audit"""
        summary = {
            "total_vulnerabilities": len(findings),
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "affected_packages": set(),
            "fixable_vulnerabilities": 0,
            "audit_score": 100,
        }

        for finding in findings:
            severity = finding.get("severity", "medium")
            package = finding.get("package_name", "")
            fixed_versions = finding.get("fixed_versions", [])

            summary["by_severity"][severity] += 1
            summary["affected_packages"].add(package)
            if fixed_versions:
                summary["fixable_vulnerabilities"] += 1

        # Convert set to count
        summary["affected_packages"] = len(summary["affected_packages"])

        # Calculate audit score
        deductions = (
            summary["by_severity"]["critical"] * 25
            + summary["by_severity"]["high"] * 15
            + summary["by_severity"]["medium"] * 5
            + summary["by_severity"]["low"] * 1
        )

        summary["audit_score"] = max(0, 100 - deductions)

        return summary
