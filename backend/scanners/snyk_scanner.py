"""
Snyk CLI Scanner - Modern dependency and code scanning
Provides superior vulnerability database coverage
Free tier available with 200 tests/month
"""

import asyncio
import json
import logging
import os
import subprocess
from contextvars import ContextVar
from typing import Dict, List

from scanners.problems import json_of, scan_problem
from scanners.snyk_deps import parse_output
from scanners.static_manifests import on_readable_manifests
from utils import scanner_proc

logger = logging.getLogger(__name__)

# Store token for use across functions
# Per scan: two scans can run at once, for different tenants.
_snyk_token: ContextVar[str | None] = ContextVar("snyk_token", default=None)


async def scan(repo_path: str, snyk_token: str = None) -> List[Dict]:
    """
    Run Snyk CLI scanner for dependency vulnerabilities

    Snyk provides:
    - Excellent vulnerability database (better than NVD alone)
    - Fix recommendations with upgrade paths
    - License compliance checking
    - Container scanning

    Args:
        repo_path: Path to repository
        snyk_token: Snyk API token for authentication
    """
    try:
        # Check if snyk is installed
        if not _is_snyk_installed():
            logger.warning("Snyk CLI not found, skipping scan. Install: npm install -g snyk")
            return []

        # Store token for use in scan functions
        _snyk_token.set(snyk_token)

        # Authenticate if token provided
        if snyk_token:
            authenticated = _authenticate_snyk(snyk_token)
            if authenticated:
                logger.info("Snyk authenticated successfully")
            else:
                logger.warning("Snyk authentication failed, scanning may be limited")
        else:
            logger.warning("No Snyk token provided, scanning may be limited")

        issues = []

        # Scan for dependency vulnerabilities
        dep_issues = await _scan_dependencies(repo_path)
        issues.extend(dep_issues)

        # Scan code for security issues (if authenticated)
        if snyk_token:
            code_issues = await _scan_code(repo_path)
            issues.extend(code_issues)

        logger.info(f"Snyk found {len(issues)} vulnerabilities")
        return issues

    except Exception as e:
        scan_problem(f"Snyk scan failed: {str(e)}")
        raise  # recorded as a failed scanner, not as a clean result


def _is_snyk_installed() -> bool:
    """Check if Snyk CLI is installed"""
    try:
        result = scanner_proc.run(
            ["snyk", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            needs_network=False
        )
        return result.returncode == 0
    except Exception:
        return False


def _authenticate_snyk(token: str) -> bool:
    """
    Authenticate Snyk CLI with token

    Args:
        token: Snyk API token

    Returns:
        True if authentication successful
    """
    try:
        # Set environment variable for Snyk authentication
        env = {'SNYK_TOKEN': token}

        # Authenticate using snyk auth command
        result = scanner_proc.run(
            ["snyk", "auth", token],
            capture_output=True,
            text=True,
            timeout=30,
            extra_env=env,
            needs_network=True
        )

        if result.returncode == 0:
            logger.info("Snyk authentication successful")
            return True
        else:
            scan_problem(f"Snyk authentication failed: {result.stderr}")
            return False

    except Exception as e:
        scan_problem(f"Snyk authentication error: {str(e)}")
        return False


@on_readable_manifests
async def _scan_dependencies(repo_path: str) -> List[Dict]:
    """Scan dependencies for known vulnerabilities, without running any build tool."""
    issues = []

    try:
        cmd = [
            "snyk", "test",
            "--json",
            "--all-projects",
            "--detection-depth=4"
        ]

        # Prepare environment with token if available
        env = {}
        if token := _snyk_token.get():
            env['SNYK_TOKEN'] = token

        result = await asyncio.to_thread(
            scanner_proc.run,
            cmd,
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=300,
            extra_env=env, needs_network=True, checkout=repo_path
        )

        if not result.stdout:
            raise RuntimeError(f"Snyk exited {result.returncode} without a report: {result.stderr[-300:]}")

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"Snyk output was not JSON: {result.stdout[:200]!r}") from None

        issues.extend(parse_output(data))

    except subprocess.TimeoutExpired:
        raise RuntimeError("Snyk dependency scan timed out") from None

    return issues


async def _scan_code(repo_path: str) -> List[Dict]:
    """Scan code for security issues using Snyk Code"""
    issues = []

    try:
        cmd = [
            "snyk", "code", "test",
            "--json"
        ]

        # Prepare environment with token if available
        env = {}
        if token := _snyk_token.get():
            env['SNYK_TOKEN'] = token

        result = await asyncio.to_thread(
            scanner_proc.run,
            cmd,
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=300,
            extra_env=env, needs_network=True, checkout=repo_path
        )

        reply = result.stdout + result.stderr
        if "not enabled" in reply or "not supported" in reply:
            logger.info("Snyk Code is not enabled for this Snyk organisation; only packages were checked")
            return []
        # Exit 1 means issues were found, 3 that there is no supported code.
        if result.returncode == 3:
            return []
        data = json_of(result, "Snyk Code", ok=(0, 1)) or {}

        # Parse Snyk Code results
        runs = data.get("runs", [])
        for run in runs:
            results = run.get("results", [])
            for finding in results:
                rule_id = finding.get("ruleId", "")
                message = finding.get("message", {}).get("text", "")

                locations = finding.get("locations", [])
                for location in locations:
                    physical = location.get("physicalLocation", {})
                    artifact = physical.get("artifactLocation", {})
                    region = physical.get("region", {})

                    file_path = artifact.get("uri", "")
                    line_start = region.get("startLine", 0)

                    # Map Snyk severity to our severity levels
                    level = finding.get("level", "warning")
                    severity = _map_snyk_level(level)

                    issue = {
                        "title": f"Snyk Code: {rule_id}",
                        "description": message,
                        "severity": severity,
                        "file_path": os.path.join(repo_path, file_path) if file_path else "",
                        "line_start": line_start,
                        "line_end": region.get("endLine", line_start),
                        "detected_by": "snyk-code",
                        "category": "Security",
                        "rule_id": rule_id,
                        "owasp_category": _get_owasp_category(rule_id),
                        "cwe": _extract_cwe(finding),
                    }
                    issues.append(issue)

    except subprocess.TimeoutExpired:
        scan_problem("Snyk code scan timed out")
    except Exception as e:
        scan_problem(f"Snyk code scan failed: {str(e)}")

    return issues


def _map_snyk_level(level: str) -> str:
    """Map Snyk severity levels to our standard levels"""
    mapping = {
        "error": "critical",
        "warning": "medium",
        "note": "low",
        "high": "high",
        "critical": "critical",
        "medium": "medium",
        "low": "low"
    }
    return mapping.get(level.lower(), "medium")


def _get_owasp_category(rule_id: str) -> str:
    """Map Snyk rule to OWASP category"""
    rule_lower = rule_id.lower()

    if "inject" in rule_lower or "sqli" in rule_lower:
        return "A03"  # Injection
    elif "xss" in rule_lower or "script" in rule_lower:
        return "A03"  # Injection
    elif "auth" in rule_lower or "password" in rule_lower:
        return "A07"  # Authentication Failures
    elif "crypto" in rule_lower or "cipher" in rule_lower:
        return "A02"  # Cryptographic Failures
    elif "access" in rule_lower or "permission" in rule_lower:
        return "A01"  # Broken Access Control
    elif "config" in rule_lower:
        return "A05"  # Security Misconfiguration
    else:
        return "A03"  # Default to Injection


def _extract_cwe(finding: Dict) -> str:
    """Extract CWE from Snyk finding"""
    properties = finding.get("properties", {})
    cwe = properties.get("cwe", [])
    if cwe and isinstance(cwe, list):
        return cwe[0]
    return ""
