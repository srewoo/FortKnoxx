"""
Pylint Scanner - Python Code Quality Analysis
License: GPL-2.0 (Free, Open Source)
Installation: pip install pylint

Features:
- PEP 8 style checking
- Error detection
- Refactoring suggestions
- Code complexity metrics
- Duplicate code detection
"""

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

from scanners.inline_suppression import mark, on_lines
from scanners.problems import scan_note, scan_problem
from utils import python_guard, scanner_proc

logger = logging.getLogger(__name__)
BATCH_FILES = 100
BUDGET_S = 900
_NOT_OURS = {".git", "node_modules", "venv", ".venv", "__pycache__"}


def _without_ignored_files(findings: list[dict]) -> list[dict]:
    """``skip-file`` leaves nothing to mark: name the file instead."""
    for finding in findings:
        if finding.get("message-id") == "I0013":
            scan_note(f"A pylint comment made it skip {finding.get('path')}")
    return [f for f in findings if f.get("message-id") != "I0013"]


def _mark_disabled(result: dict, repo_path: str) -> None:
    """``I0020``: "Suppressed 'unused-variable' (from line 8)"."""
    source = re.search(r"from line (\d+)", result["description"])
    line = int(source.group(1)) if source else result["line_start"]
    path = os.path.join(repo_path, result["file_path"])
    mark(result, on_lines(path, line, line, "pylint") or "a pylint disable comment")


class PylintScanner:
    """
    Pylint scanner for Python code quality analysis.

    Provides comprehensive code analysis including:
    - Convention violations (C)
    - Refactoring suggestions (R)
    - Warnings (W)
    - Errors (E)
    - Fatal errors (F)
    """

    def __init__(self):
        self.tool_path = shutil.which("pylint")

        # Pylint message categories mapped to severity
        self.severity_map = {
            "F": "critical",   # Fatal
            "E": "high",       # Error
            "W": "medium",     # Warning
            "R": "low",        # Refactor
            "C": "low",        # Convention
            "I": "low"         # Informational
        }

        # OWASP mapping for quality issues
        self.owasp_map = {
            "E": "A04",  # Insecure Design (errors indicate design issues)
            "W": "A05",  # Security Misconfiguration
            "R": "A04",  # Insecure Design
            "C": "A05",  # Misconfiguration (style issues)
            "F": "A04",  # Fatal = design issue
        }

    async def is_available(self) -> bool:
        """Check if pylint is installed"""
        return self.tool_path is not None

    async def scan(self, repo_path: str, config_file: str | None = None) -> list[dict]:
        """
        Run Pylint scan on Python files in the repository.

        Args:
            repo_path: Path to the repository
            config_file: Optional path to pylintrc config file

        Returns:
            List of quality issues found
        """
        if not await self.is_available():
            logger.warning("Pylint not available, skipping scan")
            return []

        # Find all Python files
        python_files = sorted(
            str(f) for f in Path(repo_path).rglob("*.py")
            if not _NOT_OURS & set(f.relative_to(repo_path).parts)
        )
        if not python_files:
            logger.info("No Python files found in repository")
            return []

        try:
            findings = await self._in_batches(self._command(config_file), python_files, repo_path, config_file)
        except subprocess.TimeoutExpired as exc:
            # Raise so the execution report records a failed scanner, not a clean result.
            raise RuntimeError("pylint timed out") from exc
        return self._parse_results(_without_ignored_files(findings), repo_path)

    def _command(self, config_file: str | None) -> list[str]:
        cmd = [
            "--output-format=json",
            "--disable=C0114,C0115,C0116",  # Disable missing docstring warnings
            "--enable=I0013,I0020",  # what ``# pylint: disable`` and ``skip-file`` hid
            "--max-line-length=120",
            # Regexes, not globs: the old "*_test.py" was an invalid regex, so pylint
            # exited with a usage error on every run and reported nothing.
            r"--ignore-patterns=^test_.*\.py$,.*_test\.py$,^conftest\.py$",
        ]
        if config_file and os.path.exists(config_file):
            cmd.append(f"--rcfile={config_file}")
        else:
            # The repository's own pylintrc can run any Python code (init-hook, load-plugins).
            cmd.append(f"--rcfile={os.devnull}")
        return cmd

    async def _in_batches(
        self, cmd: list[str], files: list[str], repo_path: str, config_file: str | None
    ) -> list[dict]:
        """Every file, a batch at a time. Out of time is a note: style findings gate nothing."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + BUDGET_S
        findings: list[dict] = []
        for start in range(0, len(files), BATCH_FILES):
            if start and loop.time() >= deadline:
                scan_note(
                    f"pylint checked {start} of {len(files)} files: "
                    f"its time budget of {BUDGET_S} seconds was used up"
                )
                break
            findings += await self._lint(cmd + files[start : start + BATCH_FILES], repo_path, config_file)
        return findings

    async def _lint(self, cmd: list[str], repo_path: str, config_file: str | None) -> list[dict]:
        # Started so that astroid cannot import the repository (gi.require_version does).
        cmd = python_guard.command(repo_path, "pylint:run_pylint", cmd)
        result = await asyncio.to_thread(
            scanner_proc.run, cmd, capture_output=True, text=True, timeout=300, cwd=repo_path,
            needs_network=False, checkout=repo_path, readable=[config_file] if config_file else [],
        )  # fmt: skip
        # Exit status is a bitmask of message types (1-31); 32 means a usage error.
        if result.returncode & 32 or not result.stdout:
            raise RuntimeError(f"pylint failed (rc {result.returncode}): {result.stderr[:300]}")
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            scan_problem(f"Failed to parse Pylint JSON output: {result.stdout[:500]}")
            return []

    def _parse_results(self, findings: list[dict], repo_path: str) -> list[dict]:
        """Parse Pylint JSON output into standard format"""
        results = []

        for finding in findings:
            message_type = finding.get("type", "C")[0].upper()

            # Get relative path
            file_path = finding.get("path", "unknown")
            if file_path.startswith(repo_path):
                file_path = file_path[len(repo_path):].lstrip("/")

            result = {
                "file_path": file_path,
                "line_start": finding.get("line", 0),
                "line_end": finding.get("endLine", finding.get("line", 0)),
                "column": finding.get("column", 0),
                "severity": self.severity_map.get(message_type, "low"),
                "category": "code-quality",
                "owasp_category": self.owasp_map.get(message_type, "A05"),
                "title": f"[{finding.get('message-id', 'unknown')}] {finding.get('symbol', 'unknown')}",
                "description": finding.get("message", ""),
                "code_snippet": "",
                "detected_by": "Pylint",
                "rule_id": finding.get("message-id", ""),
                "symbol": finding.get("symbol", ""),
                "module": finding.get("module", ""),
                "obj": finding.get("obj", ""),
                "quality_type": message_type,  # F, E, W, R, C
            }

            if finding.get("message-id") == "I0020":
                _mark_disabled(result, repo_path)
            results.append(result)

        return results

    def get_quality_summary(self, findings: list[dict]) -> dict:
        """Generate a summary of code quality metrics"""
        summary = {
            "total_issues": len(findings),
            "by_type": {
                "fatal": 0,
                "error": 0,
                "warning": 0,
                "refactor": 0,
                "convention": 0
            },
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "quality_score": 100
        }

        type_map = {
            "F": "fatal",
            "E": "error",
            "W": "warning",
            "R": "refactor",
            "C": "convention"
        }

        for finding in findings:
            quality_type = finding.get("quality_type", "C")
            severity = finding.get("severity", "low")

            if quality_type in type_map:
                summary["by_type"][type_map[quality_type]] += 1
            summary["by_severity"][severity] += 1

        # Calculate quality score (deductions based on issue types)
        deductions = (
            summary["by_type"]["fatal"] * 20 +
            summary["by_type"]["error"] * 10 +
            summary["by_type"]["warning"] * 3 +
            summary["by_type"]["refactor"] * 1 +
            summary["by_type"]["convention"] * 0.5
        )

        summary["quality_score"] = max(0, 100 - deductions)

        return summary
