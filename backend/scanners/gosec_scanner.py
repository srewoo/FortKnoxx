"""
Gosec Scanner - Go Security Checker
Inspects Go source code for security problems
"""

import asyncio
import json
import logging
import os
import re
import subprocess
from pathlib import Path

from scanners.inline_suppression import mark, nearest_above
from scanners.problems import scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)

_GO_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
# 'import "C"', or "C" anywhere in an 'import ( ... )' block. Applied without comments.
_CGO_IMPORT = re.compile(r'(?:^|;)\s*import\s*(?:\([^)]*?)?"C"', re.MULTILINE)


async def scan(repo_path: str) -> list[dict]:
    """
    Run Gosec scanner for Go security vulnerabilities

    Gosec detects:
    - Hardcoded credentials
    - SQL injection
    - Command injection
    - Path traversal
    - Weak cryptography
    - Insecure TLS configurations
    - Integer overflow
    - Memory safety issues
    """
    try:
        # Check if gosec is installed
        if not _is_gosec_installed():
            logger.warning("Gosec not found, skipping scan. Install: go install github.com/securego/gosec/v2/cmd/gosec@latest")
            return []

        # Check if there are Go files
        if not _has_go_files(repo_path):
            logger.info("No Go files found in repository")
            return []

        cmd = [
            "gosec",
            "-fmt=json",
            "-exclude-generated",
            "-track-suppressions",  # #nosec results are listed and marked
            "./..."
        ]

        result = await asyncio.to_thread(
            scanner_proc.run,
            cmd,
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=300,
            needs_network=True, checkout=repo_path, repo_writable=True,
            # No C compiler on the repository's #cgo lines, and no toolchain its go.mod names.
            extra_env={"CGO_ENABLED": "0", "GOTOOLCHAIN": "local"},
        )
        if cgo := _cgo_files(repo_path):
            scan_problem(f"gosec did not check {len(cgo)} files that use cgo, e.g. {cgo[0]}")

        # Exit 1 means issues found. No JSON plus stderr is a crash (e.g. gosec built
        # against a different Go toolchain: "package ... without types"); raise so
        # the scan records a failed scanner instead of a clean Go result.
        # It always writes a report (with -quiet it would hide packages it can't compile).
        if not result.stdout.strip():
            raise RuntimeError(f"gosec failed (rc {result.returncode}): {result.stderr.strip()[-300:]}")

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"gosec output was not JSON: {result.stdout[:200]!r}") from None

        # "" and "-" hold notes about the build as a whole
        broken = [path for path in data.get("Golang errors") or {} if path not in ("", "-")]
        if broken:
            scan_problem(f"gosec could not compile {len(broken)} files, e.g. {os.path.relpath(broken[0], repo_path)}")

        issues = []
        for finding in data.get("Issues") or []:
            severity = _map_gosec_severity(finding.get("severity", "MEDIUM"))

            # Extract code snippet
            code = finding.get("code", "")

            issue = {
                "title": f"Go Security: {finding.get('details', 'Security issue')}",
                "description": _build_description(finding),
                "severity": severity,
                "file_path": finding.get("file", ""),
                "line_start": int(finding.get("line", "0").split("-")[0]) if finding.get("line") else 0,
                "line_end": int(finding.get("line", "0").split("-")[-1]) if finding.get("line") else 0,
                "code_snippet": code,
                "detected_by": "gosec",
                "category": "Go Security",
                "rule_id": finding.get("rule_id", ""),
                "cwe": finding.get("cwe", {}).get("id", "") if isinstance(finding.get("cwe"), dict) else "",
                "owasp_category": _get_owasp_category(finding.get("rule_id", "")),
            }
            if finding.get("suppressions"):
                mark(issue, nearest_above(issue["file_path"], issue["line_start"], "gosec"))
            issues.append(issue)

        logger.info(f"Gosec found {len(issues)} Go security issues")
        return issues

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("gosec timed out") from exc


def _is_gosec_installed() -> bool:
    """Check if gosec is installed"""
    try:
        result = scanner_proc.run(
            ["gosec", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            needs_network=False
        )
        return result.returncode == 0
    except Exception:
        return False


def _cgo_files(repo_path: str) -> list[str]:
    found = []
    for path in Path(repo_path).rglob("*.go"):
        if not path.is_file() or "vendor" in path.parts or path.name.endswith("_test.go"):
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        if _CGO_IMPORT.search(_GO_COMMENT.sub(" ", source)):
            found.append(path.relative_to(repo_path).as_posix())
    return sorted(found)


def _has_go_files(repo_path: str) -> bool:
    """Check if repository contains Go files"""
    for root, _, files in os.walk(repo_path):
        for file in files:
            if file.endswith(".go"):
                return True
    return False


def _map_gosec_severity(severity: str) -> str:
    """Map Gosec severity to standard levels"""
    mapping = {
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low"
    }
    return mapping.get(severity.upper(), "medium")


def _build_description(finding: dict) -> str:
    """Build detailed description from Gosec finding"""
    description = finding.get("details", "")

    # Add CWE info if available
    cwe = finding.get("cwe", {})
    if isinstance(cwe, dict) and cwe.get("id"):
        description += f"\n\nCWE: {cwe.get('id')} - {cwe.get('name', '')}"
        if cwe.get("url"):
            description += f"\nReference: {cwe['url']}"

    return description


def _get_owasp_category(rule_id: str) -> str:
    """Map Gosec rule to OWASP category"""
    # Gosec rule ID mappings
    injection_rules = ["G201", "G202", "G203"]  # SQL, Template, Subprocess
    crypto_rules = ["G401", "G402", "G403", "G404", "G501", "G502", "G503", "G504", "G505"]
    secrets_rules = ["G101", "G102"]
    file_rules = ["G301", "G302", "G303", "G304", "G305", "G306", "G307"]
    network_rules = ["G102", "G110", "G111", "G112"]

    if rule_id in injection_rules:
        return "A03"  # Injection
    elif rule_id in crypto_rules:
        return "A02"  # Cryptographic Failures
    elif rule_id in secrets_rules:
        return "A07"  # Authentication Failures
    elif rule_id in file_rules:
        return "A01"  # Broken Access Control
    elif rule_id in network_rules:
        return "A05"  # Security Misconfiguration
    else:
        return "A03"  # Default to Injection
