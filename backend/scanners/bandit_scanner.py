"""
Bandit Scanner - Python Security Linter
Free and open-source tool for finding common security issues in Python code.
All severities are collected, LOW included; ``# nosec`` is reported, not obeyed.
"""

import asyncio
import logging
import os
import shutil
import subprocess
from typing import Dict, List, Optional

from scanners.inline_suppression import files_with, mark_hidden, nearest_above
from scanners.problems import json_of, scan_problem
from utils import scanner_proc
from utils.checkout_view import private_dir, write_new

logger = logging.getLogger(__name__)


class BanditScanner:
    """
    Bandit - Python security linter (FREE)

    Detects:
    - Hardcoded passwords
    - SQL injection
    - Shell injection
    - Insecure deserialization
    - Weak cryptography
    - Path traversal
    - And 40+ other security issues

    Installation: pip install bandit
    """

    def __init__(self):
        self.bandit_path = shutil.which("bandit")

    async def is_available(self) -> bool:
        """Check if Bandit is installed"""
        return self.bandit_path is not None

    async def scan(self, repo_path: str, confidence_level: str = "LOW") -> List[Dict]:
        """
        Scan Python files for security issues

        Args:
            repo_path: Path to repository
            confidence_level: LOW, MEDIUM, or HIGH

        Returns:
            List of vulnerabilities found
        """
        if not await self.is_available():
            logger.warning("Bandit not installed. Run: pip install bandit")
            return []

        try:
            # Find Python files
            python_files = self._find_python_files(repo_path)

            if not python_files:
                logger.info("No Python files found")
                return []

            vulnerabilities = await self._with_marks(repo_path)
            logger.info(f"Bandit found {len(vulnerabilities)} issues")
            return vulnerabilities

        except subprocess.TimeoutExpired:
            scan_problem("Bandit scan timed out")
            return []
        except Exception as e:
            scan_problem(f"Bandit scan error: {str(e)}")
            return []

    async def _run(self, repo_path: str, *extra: str) -> dict:
        """Every severity is collected: LOW holds hardcoded passwords and shell use."""
        cmd = [
            self.bandit_path,
            "-r", repo_path,
            "-f", "json",
            "--quiet",
            *extra,
            "--exclude", "**/venv/**,**/node_modules/**,**/.git/**,**/__pycache__/**",
        ]
        # Without --ini, Bandit obeys a .bandit found anywhere in the repository,
        # also one that sends it to scan folders outside the checkout.
        with private_dir("bandit") as work:
            ini = write_new(os.path.join(work, "bandit.ini"), "[bandit]\n")
            result = await asyncio.to_thread(
                scanner_proc.run, [*cmd, "--ini", ini], capture_output=True, text=True, timeout=300,
                needs_network=False, checkout=repo_path, readable=[ini],
            )
        return json_of(result, "Bandit", ok=(0, 1)) or {}  # exit 1 means issues were found

    async def _with_marks(self, repo_path: str) -> list[dict]:
        data = await self._run(repo_path, "--ignore-nosec")
        if broken := [str(e.get("filename")) for e in data.get("errors") or []]:
            scan_problem(f"Bandit could not read {len(broken)} files, e.g. {broken[0]}")
        every = self._parse_results(data)
        if not any(files_with(repo_path, "bandit", lambda name: name.endswith(".py"))):
            return every
        visible = self._parse_results(await self._run(repo_path))
        return mark_hidden(every, visible, _key, _directive)

    def _find_python_files(self, repo_path: str) -> List[str]:
        """Find all Python files in repository"""
        python_files = []

        for root, dirs, files in os.walk(repo_path):
            # Skip common directories
            dirs[:] = [d for d in dirs if d not in ['venv', '.git', '__pycache__', 'node_modules']]

            for file in files:
                if file.endswith('.py'):
                    python_files.append(os.path.join(root, file))

        return python_files

    def _parse_results(self, data: Dict) -> List[Dict]:
        """Parse Bandit JSON output to vulnerability format"""
        vulnerabilities = []

        for result in data.get('results', []):
            vuln = {
                'file_path': result.get('filename', 'unknown'),
                'line_start': result.get('line_number', 0),
                'line_end': result.get('line_number', 0),
                'severity': self._map_severity(result.get('issue_severity', 'MEDIUM')),
                'category': f"bandit-{result.get('test_id', 'unknown')}",
                'owasp_category': self._map_to_owasp(result.get('test_id', ''), result.get('issue_text', '')),
                'title': result.get('issue_text', 'Security Issue'),
                'description': f"{result.get('issue_text', '')}\\n\\n{result.get('more_info', '')}",
                'code_snippet': result.get('code', ''),
                'cwe': self._cwe_for(result),
                'confidence': result.get('issue_confidence', 'MEDIUM').lower(),
                'detected_by': 'Bandit'
            }
            vulnerabilities.append(vuln)

        return vulnerabilities

    def _map_severity(self, bandit_severity: str) -> str:
        """Map Bandit severity to standard format"""
        mapping = {
            'HIGH': 'high',
            'MEDIUM': 'medium',
            'LOW': 'low'
        }
        return mapping.get(bandit_severity, 'medium')

    def _map_to_owasp(self, test_id: str, issue_text: str) -> str:
        """Map Bandit finding to OWASP Top 10"""
        text = f"{test_id} {issue_text}".lower()

        if 'sql' in text or 'injection' in text:
            return 'A03'  # Injection
        elif 'password' in text or 'hardcoded' in text or 'secret' in text:
            return 'A07'  # Identification and Authentication Failures
        elif 'crypto' in text or 'hash' in text or 'weak' in text:
            return 'A02'  # Cryptographic Failures
        elif 'pickle' in text or 'deserial' in text:
            return 'A08'  # Software and Data Integrity Failures
        elif 'shell' in text or 'exec' in text or 'eval' in text:
            return 'A03'  # Injection
        elif 'assert' in text or 'debug' in text:
            return 'A05'  # Security Misconfiguration
        else:
            return 'A05'  # Default to Security Misconfiguration

    def _cwe_for(self, result: Dict) -> Optional[str]:
        """Prefer Bandit's own ``issue_cwe`` (authoritative since 1.7.3)."""
        cwe_id = (result.get('issue_cwe') or {}).get('id')
        if cwe_id:
            return f"CWE-{int(cwe_id)}"
        return self._get_cwe(result.get('test_id', ''))

    def _get_cwe(self, test_id: str) -> Optional[str]:
        """Fallback CWE for a Bandit test id, used only when the JSON lacks
        ``issue_cwe`` (Bandit < 1.7.3). Mirrors Bandit's own mapping; the
        previous hand-written table mislabelled e.g. B401 telnet as CWE-89
        (SQLi) and B307 eval as CWE-327, corrupting dedup and compliance."""
        return _BANDIT_CWE.get(test_id)

def _key(finding: dict) -> tuple:
    return finding["file_path"], finding["line_start"], finding["category"], finding["code_snippet"]


def _directive(finding: dict) -> str:
    return nearest_above(finding["file_path"], finding["line_start"], "bandit")


_BANDIT_CWE: dict[str, str] = {
    'B201': 'CWE-94',
    'B301': 'CWE-502',
    'B302': 'CWE-502',
    'B303': 'CWE-327',
    'B304': 'CWE-327',
    'B305': 'CWE-327',
    'B306': 'CWE-377',
    'B307': 'CWE-78',
    'B308': 'CWE-80',
    'B310': 'CWE-22',
    'B311': 'CWE-330',
    'B312': 'CWE-319',
    'B313': 'CWE-20',
    'B314': 'CWE-20',
    'B315': 'CWE-20',
    'B316': 'CWE-20',
    'B317': 'CWE-20',
    'B318': 'CWE-20',
    'B319': 'CWE-20',
    'B320': 'CWE-20',
    'B321': 'CWE-319',
    'B323': 'CWE-295',
    'B324': 'CWE-327',
    'B401': 'CWE-319',
    'B402': 'CWE-319',
    'B403': 'CWE-502',
    'B404': 'CWE-78',
    'B405': 'CWE-20',
    'B406': 'CWE-20',
    'B407': 'CWE-20',
    'B408': 'CWE-20',
    'B409': 'CWE-20',
    'B410': 'CWE-20',
    'B411': 'CWE-20',
    'B412': 'CWE-284',
    'B413': 'CWE-327',
    'B501': 'CWE-295',
    'B502': 'CWE-327',
    'B503': 'CWE-327',
    'B504': 'CWE-327',
    'B505': 'CWE-326',
    'B506': 'CWE-20',
    'B507': 'CWE-295',
    'B601': 'CWE-78',
    'B602': 'CWE-78',
    'B603': 'CWE-78',
    'B604': 'CWE-78',
    'B605': 'CWE-78',
    'B606': 'CWE-78',
    'B607': 'CWE-78',
    'B608': 'CWE-89',
    'B609': 'CWE-78',
    'B610': 'CWE-89',
    'B611': 'CWE-89',
    'B612': 'CWE-94',
    'B613': 'CWE-838',
    'B614': 'CWE-502',
    'B615': 'CWE-494',
    'B701': 'CWE-94',
    'B702': 'CWE-80',
    'B703': 'CWE-80',
    'B704': 'CWE-80',
}
