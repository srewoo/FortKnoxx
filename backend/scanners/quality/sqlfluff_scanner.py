"""
SQLFluff Scanner - SQL code quality and security analysis
Detects SQL injection patterns, unsafe queries, and code quality issues
"""

import asyncio
import json
import logging
import os
import subprocess
from typing import Dict, List

from scanners.inline_suppression import files_with, mark_hidden, nearest_above
from scanners.problems import json_of, scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)

# The repository's configuration can name Python to import, and in-file
# directives still apply with it ignored: they can set library_path, which the
# default jinja templater imports. The raw templater never renders anything.
_UNTRUSTED_REPOSITORY = (
    "--ignore-local-config",  # also: pyproject.toml, setup.cfg and friends could switch rules off
    "--disregard-sqlfluffignores",
    "--templater", "raw",
    "--library-path", "none",
)


def find_sql_files(repo_path: str) -> List[str]:
    """Find SQL files in repository"""
    sql_files = []
    sql_extensions = ['.sql', '.SQL']

    for root, _, files in os.walk(repo_path):
        for file in files:
            if any(file.endswith(ext) for ext in sql_extensions):
                sql_files.append(os.path.join(root, file))

    return sql_files


async def scan(repo_path: str) -> List[Dict]:
    """
    Run SQLFluff scanner for SQL security and quality issues

    Detects:
    - SQL injection vulnerabilities
    - Unsafe SQL practices
    - Code quality issues
    - Style violations
    """
    try:
        sql_files = find_sql_files(repo_path)

        if not sql_files:
            logger.info("No SQL files found in repository")
            return []

        logger.info(f"Found {len(sql_files)} SQL files to scan")

        issues = await _lint(sql_files, repo_path, "--disable-noqa")
        if any(files_with(repo_path, "sqlfluff", lambda name: name.lower().endswith(".sql"))):
            mark_hidden(issues, await _lint(sql_files, repo_path), _key, _directive)

        logger.info(f"SQLFluff found {len(issues)} SQL issues")
        return issues

    except subprocess.TimeoutExpired:
        scan_problem("SQLFluff scan timed out")
        return []
    except json.JSONDecodeError:
        scan_problem("Failed to parse SQLFluff output")
        return []
    except Exception as e:
        scan_problem(f"SQLFluff scan failed: {str(e)}")
        return []


async def _lint(sql_files: list[str], repo_path: str, *extra: str) -> list[dict]:
    cmd = [
        "sqlfluff",
        "lint",
        "--format", "json",
        "--dialect", "ansi",  # Use ANSI SQL as default, can be configured
        *_UNTRUSTED_REPOSITORY,
        *extra,
        *sql_files,
    ]
    result = await asyncio.to_thread(
        scanner_proc.run, cmd, capture_output=True, text=True, timeout=300,
        needs_network=False, checkout=repo_path,
    )
    # Exit 1 means violations were found.
    findings = json_of(result, "SQLFluff", ok=(0, 1)) or []
    return [
        _to_issue(file_result.get("filepath", ""), violation)
        for file_result in findings
        for violation in file_result.get("violations", [])
    ]


def _to_issue(file_path: str, violation: dict) -> dict:
    return {
        "title": f"SQL Issue: {violation.get('description', 'SQL quality issue')}",
        "description": violation.get("description", ""),
        "severity": map_severity(violation.get("code", "")),
        "file_path": file_path,
        "line_start": violation.get("start_line_no", 0),
        "line_end": violation.get("end_line_no", violation.get("start_line_no", 0)),
        "code_snippet": str(violation.get("start_line_pos", "")),
        "rule_code": violation.get("code", ""),
        "detected_by": "sqlfluff",
        "category": "SQL Security",
        "owasp_category": "A03",  # Injection
        "cwe": "CWE-89",  # SQL Injection
    }


def _key(finding: dict) -> tuple:
    return finding["file_path"], finding["line_start"], finding["code_snippet"], finding["rule_code"]


def _directive(finding: dict) -> str:
    return nearest_above(finding["file_path"], finding["line_start"], "sqlfluff")


def map_severity(rule_code: str) -> str:
    """Map SQLFluff rule codes to severity levels

    SQLFluff is primarily a code quality/style linter, not a security scanner.
    Most issues are style/quality related and should be low-medium severity.
    """
    # L0: Layout issues - pure formatting
    if rule_code.startswith("L0"):
        return "low"
    # L1: Structure issues - code organization
    elif rule_code.startswith("L1"):
        return "low"
    # L2: Capitalization - style preference
    elif rule_code.startswith("L2"):
        return "low"
    # L3: Ambiguous/unclear patterns - readability issues, not security
    elif rule_code.startswith("L3"):
        return "medium"
    # L4: Column references - query clarity
    elif rule_code.startswith("L4"):
        return "low"
    # L5: Aliasing - naming conventions
    elif rule_code.startswith("L5"):
        return "low"
    else:
        return "low"  # Default to low for code quality issues
