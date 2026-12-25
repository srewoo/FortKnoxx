"""
ShellCheck Scanner - Shell Script Analysis
License: GPL-3.0 (Free, Open Source)
Installation: brew install shellcheck (macOS) or apt install shellcheck (Linux)

Features:
- Syntax errors detection
- Semantic issues identification
- Best practice violations
- POSIX compliance checking
- Bash/sh/dash/ksh support
"""

import asyncio
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scanners.inline_suppression import (
    copy_without_directives,
    mark_hidden,
    nearest_above,
    on_lines,
)
from scanners.problems import json_of, scan_note, scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)
MAX_FILES = 500


class ShellCheckScanner:
    """
    ShellCheck scanner for shell script analysis.

    Checks for:
    - Quoting issues
    - Command substitution problems
    - Test operator issues
    - Deprecated syntax
    - Portability issues
    - Common mistakes
    """

    # Severity mapping (ShellCheck uses: error, warning, info, style)
    SEVERITY_MAP = {
        "error": "high",
        "warning": "medium",
        "info": "low",
        "style": "low"
    }

    # Common issue categories mapped to OWASP
    OWASP_MAP = {
        # Command injection related
        "SC2086": "A03",  # Injection - Double quote to prevent globbing
        "SC2046": "A03",  # Injection - Quote command substitution
        "SC2091": "A03",  # Injection - Remove surrounding $()
        "SC2116": "A03",  # Injection - Useless echo
        # Security misconfiguration
        "SC2034": "A05",  # Unused variable
        "SC2154": "A05",  # Variable referenced but not assigned
        # Insecure design
        "SC2006": "A04",  # Use $() instead of ``
        "SC2012": "A04",  # Use find instead of ls
    }

    def __init__(self):
        self.tool_path = shutil.which("shellcheck")

    async def is_available(self) -> bool:
        """Check if shellcheck is installed"""
        return self.tool_path is not None

    async def scan(self, repo_path: str) -> list[dict]:
        """
        Run ShellCheck on all shell scripts in the repository.

        Args:
            repo_path: Path to the repository

        Returns:
            List of issues found
        """
        if not await self.is_available():
            logger.warning("ShellCheck not available, skipping scan")
            return []

        try:
            # Find all shell scripts
            shell_files = []
            repo = Path(repo_path)

            # Common shell script extensions
            extensions = [".sh", ".bash", ".ksh", ".zsh"]
            for ext in extensions:
                shell_files.extend(repo.rglob(f"*{ext}"))

            # Also check files without extension that have shebang
            for file_path in repo.rglob("*"):
                if file_path.is_file() and file_path.suffix == "":
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            first_line = f.readline()
                            if first_line.startswith("#!") and any(
                                shell in first_line for shell in ["bash", "sh", "zsh", "ksh"]
                            ):
                                shell_files.append(file_path)
                    except Exception:
                        continue

            if not shell_files:
                logger.info("No shell scripts found in repository")
                return []

            # Exclude common directories
            shell_files = [
                f for f in shell_files
                if not any(
                    excluded in str(f)
                    for excluded in ["node_modules", "venv", ".venv", ".git", "__pycache__"]
                )
            ]

            found = sorted(set(shell_files))
            if len(found) > MAX_FILES:  # a style tool: say so, without failing the scan
                scan_note(f"ShellCheck checked {MAX_FILES} of {len(found)} files")
            results = []
            for shell_file in found[:MAX_FILES]:
                results.extend(await self._scan_marked(shell_file, repo_path))

            return results

        except Exception as e:
            scan_problem(f"ShellCheck scan error: {str(e)}")
            return []

    async def _scan_marked(self, file_path: Path, repo_path: str) -> list[dict]:
        """No switch turns ``disable`` off, so a copy without it shows what it hides."""
        visible = await self._scan_file(file_path, repo_path)
        if not on_lines(file_path, 1, sys.maxsize, "shellcheck"):
            return visible
        with tempfile.TemporaryDirectory(prefix="fkx-shellcheck-") as work:
            work = os.path.realpath(work)
            copy_without_directives(repo_path, [file_path], "shellcheck", work)
            every = await self._scan_file(Path(work, file_path.relative_to(repo_path)), work)
        return mark_hidden(
            every,
            visible,
            lambda f: (f["line_start"], f["column"], f["rule_id"]),
            lambda f: nearest_above(file_path, f["line_start"], "shellcheck"),
        )

    async def _scan_file(self, file_path: Path, repo_path: str) -> list[dict]:
        """Scan a single shell script file"""
        try:
            cmd = [
                self.tool_path,
                "--format=json1",
                "--severity=warning",  # Include warning and above
                "--external-sources",  # Allow sourcing external files
                "--norc",  # a repository's .shellcheckrc must not steer the run
                str(file_path)
            ]

            result = await asyncio.to_thread(
                scanner_proc.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
                needs_network=False, checkout=repo_path
            )

            return self._parse_results(json_of(result, "ShellCheck", ok=(0, 1)) or {}, repo_path)

        except subprocess.TimeoutExpired:
            scan_problem(f"ShellCheck timed out for {file_path}")
            return []
        except Exception as e:
            scan_problem(f"ShellCheck error for {file_path}: {str(e)}")
            return []

    def _parse_results(self, data: dict, repo_path: str) -> list[dict]:
        """Parse ShellCheck JSON output"""
        results = []

        comments = data.get("comments", [])
        for comment in comments:
            code = f"SC{comment.get('code', '0000')}"
            level = comment.get("level", "warning")

            # Get file path
            file_path = comment.get("file", "unknown")
            if file_path.startswith(repo_path):
                file_path = file_path[len(repo_path):].lstrip("/")

            # Determine OWASP category
            owasp = self.OWASP_MAP.get(code, "A05")

            result = {
                "file_path": file_path,
                "line_start": comment.get("line", 0),
                "line_end": comment.get("endLine", comment.get("line", 0)),
                "column": comment.get("column", 0),
                "severity": self.SEVERITY_MAP.get(level, "low"),
                "category": "shell-script",
                "owasp_category": owasp,
                "title": f"[{code}] Shell Script Issue",
                "description": comment.get("message", ""),
                "code_snippet": "",
                "detected_by": "ShellCheck",
                "rule_id": code,
                # ShellCheck emits "fix": null when it has no suggestion.
                "fix": (comment.get("fix") or {}).get("replacements", []),
                "wiki_url": f"https://www.shellcheck.net/wiki/{code}",
            }

            results.append(result)

        return results

    def get_shell_summary(self, findings: list[dict]) -> dict:
        """Generate a summary of shell script issues"""
        summary = {
            "total_issues": len(findings),
            "by_severity": {
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "common_issues": {},
            "shell_score": 100
        }

        for finding in findings:
            severity = finding.get("severity", "low")
            rule_id = finding.get("rule_id", "unknown")

            summary["by_severity"][severity] += 1
            summary["common_issues"][rule_id] = summary["common_issues"].get(rule_id, 0) + 1

        # Calculate shell script score
        deductions = (
            summary["by_severity"]["high"] * 10 +
            summary["by_severity"]["medium"] * 3 +
            summary["by_severity"]["low"] * 1
        )

        summary["shell_score"] = max(0, 100 - deductions)

        # Sort common issues by frequency
        summary["common_issues"] = dict(
            sorted(summary["common_issues"].items(), key=lambda x: x[1], reverse=True)[:10]
        )

        return summary
