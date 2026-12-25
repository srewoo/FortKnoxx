"""
Horusec Scanner - Multi-Language Security Analysis
Open-source tool that performs static code analysis to identify security flaws
Supports: Python, JavaScript, Go, Java, C#, Ruby, PHP, Kotlin, Dart, and more
"""

import asyncio
import json
import logging
import os
import shutil
import subprocess
import tempfile

from utils import scanner_proc
from utils.checkout_view import write_new

logger = logging.getLogger(__name__)


_SKIP_DIRS = frozenset({".git", ".horusec", "node_modules", "vendor", "venv", ".venv", "__pycache__"})
# Horusec opens all files at once. A few thousand exhaust the threads a process
# may have, and it dies with "failed to create new OS thread".
_BATCH_FILES = 800
_CONFIG_NAME = "horusec-config.json"
_MAX_FILE_BYTES = 1_000_000  # bundled fonts, generated code; Semgrep has the same limit


def _source_files(repo_path: str) -> list[str]:
    """Regular files relative to the repository, without dependencies and huge files."""
    found = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(root, name)
            if not os.path.islink(path) and os.path.getsize(path) <= _MAX_FILE_BYTES:
                found.append(os.path.relpath(path, repo_path))
    return found


def _batches(files: list[str]) -> list[list[str]]:
    return [files[n : n + _BATCH_FILES] for n in range(0, len(files), _BATCH_FILES)]


def _error_text(result: subprocess.CompletedProcess) -> str:
    """The reason for a crash, without the routine log lines ("Config file not found")."""
    lines = (result.stderr or result.stdout).splitlines()
    return "\n".join(line for line in lines if line.strip() and "level=" not in line)[-300:]


def _run_batch(repo_path: str, files: list[str]) -> list[dict]:
    """Analyse a copy of ``files``: Horusec writes a .horusec folder into the project it scans."""
    with tempfile.TemporaryDirectory(prefix="fkx-horusec-") as work:
        project = os.path.join(work, "project")
        for name in files:
            if os.path.basename(name).lower() == _CONFIG_NAME:
                continue  # it can name a log file to write and a server to send the results to
            target = os.path.join(project, name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(os.path.join(repo_path, name), target)
        # Horusec only accepts an output path ending in .json.
        report = os.path.join(work, "report.json")
        cmd = [
            "horusec",
            "start",
            "-p",
            project,
            "-o",
            "json",
            "-O",
            report,
            "--disable-docker",
            "--enable-git-history=false",
            "--config-file-path",
            write_new(os.path.join(os.path.realpath(work), _CONFIG_NAME), "{}"),
        ]
        result = scanner_proc.run(
            cmd, capture_output=True, text=True, timeout=600,
            needs_network=False, checkout=project, repo_writable=True, writable=[work],
        )  # fmt: skip
        if not os.path.exists(report):
            raise RuntimeError(f"Horusec wrote no report (rc {result.returncode}): {_error_text(result)}")
        with open(report) as handle:
            return json.load(handle).get("analysisVulnerabilities") or []


async def scan(repo_path: str) -> list[dict]:
    """
    Run Horusec multi-language security scanner

    Horusec detects:
    - Hardcoded secrets and credentials
    - SQL injection
    - XSS vulnerabilities
    - Command injection
    - Path traversal
    - Insecure cryptography
    - Security misconfigurations
    - Vulnerable dependencies
    - And many more across 18+ languages
    """
    try:
        # Check if horusec is installed
        if not _is_horusec_installed():
            logger.warning(
                "Horusec not found, skipping scan. Install: curl -fsSL https://raw.githubusercontent.com/ZupIT/horusec/main/deployments/scripts/install.sh | bash"
            )
            return []

        issues = []
        analysis_vulns = []
        for files in _batches(_source_files(repo_path)):
            analysis_vulns += await asyncio.to_thread(_run_batch, repo_path, files)

        for vuln_wrapper in analysis_vulns:
            vuln = vuln_wrapper.get("vulnerabilities", {})

            if not vuln:
                continue

            severity = _map_severity(vuln.get("severity", "MEDIUM"))

            # Build description
            description = vuln.get("details", "")
            if vuln.get("code"):
                description += f"\n\nCode:\n```\n{vuln['code']}\n```"

            issue = {
                "title": f"{vuln.get('language', 'Code')}: {vuln.get('securityTool', 'Horusec')} - {_get_short_title(vuln)}",
                "description": description,
                "severity": severity,
                "file_path": vuln.get("file", ""),
                "line_start": int(vuln.get("line", "0")) if vuln.get("line") else 0,
                "line_end": int(vuln.get("line", "0")) if vuln.get("line") else 0,
                "column": int(vuln.get("column", "0")) if vuln.get("column") else 0,
                "code_snippet": vuln.get("code", "")[:500],
                "detected_by": "horusec",
                "category": f"{vuln.get('language', 'Code')} Security",
                "rule_id": vuln.get("rule_id", ""),
                "security_tool": vuln.get("securityTool", ""),
                "confidence": vuln.get("confidence", ""),
                "owasp_category": _get_owasp_category(vuln),
                "cwe": _extract_cwe(vuln),
                "vulnerability_type": vuln.get("type", ""),
            }
            issues.append(issue)

        logger.info(f"Horusec found {len(issues)} security issues")
        return issues

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Horusec timed out") from exc


def _is_horusec_installed() -> bool:
    """Check if Horusec is installed"""
    try:
        result = scanner_proc.run(["horusec", "version"], capture_output=True, text=True, timeout=10, needs_network=False)
        return result.returncode == 0
    except Exception:
        return False


def _map_severity(severity: str) -> str:
    """Map Horusec severity to standard levels"""
    mapping = {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "INFO": "low",
        "UNKNOWN": "medium",
    }
    return mapping.get(severity.upper(), "medium")


def _get_short_title(vuln: dict) -> str:
    """Get a short title from vulnerability details"""
    details = vuln.get("details", "")

    # Take first sentence or first 100 chars
    if ". " in details:
        return details.split(". ")[0]
    elif len(details) > 100:
        return details[:100] + "..."
    elif details:
        return details
    else:
        return vuln.get("type", "Security Issue")


def _get_owasp_category(vuln: dict) -> str:
    """Map Horusec finding to OWASP category"""
    details_lower = vuln.get("details", "").lower()
    vuln_type = vuln.get("type", "").lower()

    if any(kw in details_lower or kw in vuln_type for kw in ["sql", "injection", "xss", "command"]):
        return "A03"  # Injection
    elif any(kw in details_lower or kw in vuln_type for kw in ["crypto", "cipher", "random", "hash"]):
        return "A02"  # Cryptographic Failures
    elif any(kw in details_lower or kw in vuln_type for kw in ["auth", "password", "credential", "secret"]):
        return "A07"  # Authentication Failures
    elif any(kw in details_lower or kw in vuln_type for kw in ["access", "permission", "path", "traversal"]):
        return "A01"  # Broken Access Control
    elif any(kw in details_lower or kw in vuln_type for kw in ["config", "header", "cors"]):
        return "A05"  # Security Misconfiguration
    elif any(kw in details_lower or kw in vuln_type for kw in ["dependency", "vulnerable", "outdated"]):
        return "A06"  # Vulnerable Components
    else:
        return "A03"  # Default


def _extract_cwe(vuln: dict) -> str:
    """Extract CWE from vulnerability info"""
    details = vuln.get("details", "")

    # Look for CWE pattern in details
    import re

    cwe_match = re.search(r"CWE-(\d+)", details, re.IGNORECASE)
    if cwe_match:
        return f"CWE-{cwe_match.group(1)}"

    # Map common vulnerability types to CWEs
    vuln_type = vuln.get("type", "").lower()
    details_lower = details.lower()

    cwe_mapping = {
        "sql": "CWE-89",
        "xss": "CWE-79",
        "command": "CWE-78",
        "path": "CWE-22",
        "hardcoded": "CWE-798",
        "password": "CWE-259",
        "credential": "CWE-798",
        "random": "CWE-330",
        "crypto": "CWE-327",
        "deserial": "CWE-502",
        "xxe": "CWE-611",
        "ssrf": "CWE-918",
        "csrf": "CWE-352",
        "open redirect": "CWE-601",
    }

    for pattern, cwe in cwe_mapping.items():
        if pattern in vuln_type or pattern in details_lower:
            return cwe

    return ""
