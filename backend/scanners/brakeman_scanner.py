"""
Brakeman Scanner - Ruby on Rails Static Security Analysis
Inspects Rails application source for security vulnerabilities.

Mirrors the module-style contract used by gosec_scanner / snyk_scanner:
an async ``scan(repo_path)`` that returns a list of vuln-shaped dicts,
and gracefully returns ``[]`` when the binary is missing, the repo has
no Ruby sources, or anything goes wrong.
"""

import asyncio
import logging
import os
import subprocess
from typing import Dict, List

from scanners.problems import json_of, scan_problem
from utils import scanner_proc
from utils.checkout_view import checkout_view

logger = logging.getLogger(__name__)


async def scan(repo_path: str) -> List[Dict]:
    """
    Run Brakeman against a Ruby on Rails application.

    Brakeman detects:
    - SQL injection
    - Cross-site scripting (XSS)
    - Command injection
    - Mass assignment
    - Unsafe redirects / SSRF
    - Insecure deserialization
    - Dangerous sends / eval
    """
    try:
        if not _is_brakeman_installed():
            logger.warning(
                "Brakeman not found, skipping scan. Install: gem install brakeman"
            )
            return []

        if not _has_ruby_files(repo_path):
            logger.info("No Ruby files found in repository")
            return []

        # config/brakeman.yml can name a folder of Ruby checks, which Brakeman loads and runs.
        with checkout_view(repo_path, _without_repository_config) as view:
            data = await _brakeman(view)
        issues = []
        for finding in data.get("warnings", []):
            issues.append(_to_vuln(finding))

        logger.info(f"Brakeman found {len(issues)} Ruby/Rails security issues")
        return issues

    except subprocess.TimeoutExpired:
        scan_problem("Brakeman scan timed out")
        return []
    except Exception as e:
        scan_problem(f"Brakeman scan failed: {str(e)}")
        return []


def _without_repository_config(relative: str) -> bool:
    return not f"/{relative}".lower().endswith(("/config/brakeman.yml", "/config/brakeman.yaml"))


async def _brakeman(repo_path: str) -> dict:
    cmd = [
        "brakeman",
        "-f", "json",
        "-q",                  # quiet: suppress the progress banner
        "--no-exit-on-warn",   # keep exit code 0 when warnings are found
        "--no-exit-on-error",  # don't fail the run on scanning errors
        repo_path,
    ]

    result = await asyncio.to_thread(
        scanner_proc.run,
        cmd,
        capture_output=True,
        text=True,
        timeout=300,
        needs_network=False,
        checkout=repo_path,
    )

    return json_of(result, "Brakeman") or {}


def _to_vuln(finding: Dict) -> Dict:
    """Convert a single Brakeman warning into the internal vuln dict."""
    line = finding.get("line")
    line_no = int(line) if isinstance(line, int) or (isinstance(line, str) and line.isdigit()) else 0

    warning_type = finding.get("warning_type", "Security Warning")
    return {
        "title": f"Ruby Security: {warning_type}",
        "description": _build_description(finding),
        "severity": _map_confidence(finding.get("confidence", "Medium")),
        "file_path": finding.get("file", ""),
        "line_start": line_no,
        "line_end": line_no,
        "code_snippet": finding.get("code", "") or "",
        "detected_by": "Brakeman",
        "category": warning_type,
        "rule_id": finding.get("check_name", ""),
        "cwe": _format_cwe(finding.get("cwe_id")),
        "owasp_category": _get_owasp_category(warning_type),
    }


def _is_brakeman_installed() -> bool:
    """Check if brakeman is installed."""
    try:
        result = scanner_proc.run(
            ["brakeman", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            needs_network=False,
        )
        return result.returncode == 0
    except Exception:
        return False


def _has_ruby_files(repo_path: str) -> bool:
    """Check if repository contains Ruby sources (a Gemfile or any .rb)."""
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor", "tmp")]
        for file in files:
            if file == "Gemfile" or file.endswith(".rb"):
                return True
    return False


def _map_confidence(confidence: str) -> str:
    """Map Brakeman confidence (High/Medium/Weak) to standard severities."""
    mapping = {
        "High": "high",
        "Medium": "medium",
        "Weak": "low",
    }
    return mapping.get(str(confidence).title(), "medium")


def _format_cwe(cwe_id) -> str:
    """Brakeman emits cwe_id as a list of ints (e.g. [89]). Take the first."""
    if isinstance(cwe_id, list) and cwe_id:
        return f"CWE-{cwe_id[0]}"
    if isinstance(cwe_id, int):
        return f"CWE-{cwe_id}"
    return ""


def _build_description(finding: Dict) -> str:
    """Build a detailed description from a Brakeman warning."""
    description = finding.get("message", "")
    user_input = finding.get("user_input")
    if user_input:
        description += f"\n\nTainted input: {user_input}"
    link = finding.get("link")
    if link:
        description += f"\nReference: {link}"
    return description


def _get_owasp_category(warning_type: str) -> str:
    """Map a Brakeman warning type to an OWASP Top 10 bucket."""
    text = warning_type.lower()
    if any(word in text for word in ["sql injection", "command injection", "xss", "cross-site scripting", "eval", "dangerous send", "remote code"]):
        return "A03"  # Injection
    if any(word in text for word in ["mass assignment", "deserialization"]):
        return "A08"  # Software & Data Integrity Failures
    if any(word in text for word in ["redirect", "ssrf", "request forgery"]):
        return "A10"  # SSRF
    if any(word in text for word in ["session", "authentication", "default routes", "csrf"]):
        return "A07"  # Identification & Authentication Failures
    if any(word in text for word in ["crypto", "weak hash", "cipher"]):
        return "A02"  # Cryptographic Failures
    if any(word in text for word in ["file access", "path traversal", "authorization", "permit"]):
        return "A01"  # Broken Access Control
    return "A05"  # Security Misconfiguration (default)
