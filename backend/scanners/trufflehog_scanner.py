"""
TruffleHog Scanner - Git History Secret Detection
Free and open-source tool for finding secrets in git history
"""

import asyncio
import json
import logging
import os
import shutil
import subprocess
import tempfile

from scanners.git_history import fetch_history, merge_copies, place
from scanners.inline_suppression import copy_without_directives, files_with, mark, on_lines
from scanners.problems import scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)


class TruffleHogScanner:
    """
    TruffleHog - Find secrets in git history (FREE)

    Detects:
    - API keys (AWS, GitHub, Stripe, etc.)
    - Private keys (SSH, PGP, etc.)
    - Database credentials
    - OAuth tokens
    - High entropy strings
    - Custom regex patterns

    Installation: pip install trufflehog
    Or: brew install trufflehog (macOS)
    """

    def __init__(self):
        self.trufflehog_path = shutil.which("trufflehog")

    async def is_available(self) -> bool:
        """Check if TruffleHog is installed"""
        return self.trufflehog_path is not None

    async def scan(self, repo_path: str, scan_history: bool = True) -> list[dict]:
        """
        Scan for secrets in repository

        Args:
            repo_path: Path to git repository
            scan_history: If True, scan entire git history

        Returns:
            List of secrets found
        """
        if not await self.is_available():
            logger.warning("TruffleHog not installed. Run: pip install trufflehog")
            return []

        if not self._is_git_repo(repo_path):
            logger.info("Not a git repository, skipping TruffleHog scan")
            return []

        source = ["filesystem", repo_path]
        if scan_history:
            await asyncio.to_thread(fetch_history, repo_path)
            source = ["git", f"file://{repo_path}"]
        vulnerabilities = self._parse_output(await self._run(source, repo_path), repo_path)
        vulnerabilities += await self._ignored(repo_path)
        logger.info(f"TruffleHog found {len(vulnerabilities)} secrets")
        return vulnerabilities

    async def _run(self, source: list[str], checkout: str) -> str:
        cmd = [self.trufflehog_path, *source, "--json", "--no-update"]
        try:
            result = await asyncio.to_thread(
                scanner_proc.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=1200,
                needs_network=True, checkout=checkout  # the history of a large repository takes a while
            )
        except subprocess.TimeoutExpired as exc:
            # Raise, so the scan records a failed scanner instead of "no secrets".
            raise RuntimeError("TruffleHog timed out") from exc
        if result.returncode != 0:
            raise RuntimeError(f"TruffleHog exited {result.returncode}: {result.stderr[-300:]}")
        return result.stdout

    async def _ignored(self, repo_path: str) -> list[dict]:
        """``trufflehog:ignore`` has no switch: those files are read again without it."""
        files = list(files_with(repo_path, "trufflehog", lambda _: True))
        if not files:
            return []
        with tempfile.TemporaryDirectory(prefix="fkx-trufflehog-") as work:
            work = os.path.realpath(work)
            copy_without_directives(repo_path, files, "trufflehog", work)
            found = self._parse_output(await self._run(["filesystem", work], work), work)
        marked = []
        for finding in found:
            relative = os.path.relpath(os.path.join(work, finding["file_path"]), work)
            line = finding["line_start"]
            if directive := on_lines(os.path.join(repo_path, relative), line, line, "trufflehog"):
                finding["file_path"] = relative
                marked.append(mark(finding, directive))
        return marked

    def _parse_output(self, stdout: str, repo_path: str) -> list[dict]:
        """One JSON object per line. A bad line must not hide the good ones."""
        found: dict[tuple, dict] = {}
        unreadable = 0
        for line in stdout.splitlines():
            if not line.strip():
                continue
            try:
                vuln = self._parse_finding(json.loads(line), repo_path)
            except json.JSONDecodeError:
                vuln = None
            if vuln:
                found[vuln.pop("_key")] = vuln  # last one wins: the oldest commit with this secret
            else:
                unreadable += 1
        if unreadable and not found:
            raise RuntimeError(f"TruffleHog output could not be read ({unreadable} lines)")
        if unreadable:
            scan_problem(f"TruffleHog: {unreadable} output lines could not be read")
        placed = [place(v, v.pop('_secret'), v['extra_data']['commit'], repo_path) for v in found.values()]
        return merge_copies(placed)

    def _is_git_repo(self, path: str) -> bool:
        """Check if directory is a git repository"""
        git_dir = os.path.join(path, '.git')
        return os.path.isdir(git_dir)

    def _parse_finding(self, finding: dict, repo_path: str) -> dict:
        """Parse TruffleHog finding to vulnerability format"""
        try:
            source_metadata = finding.get('SourceMetadata', {})
            data = source_metadata.get('Data', {})

            # File and line sit under the source that was scanned
            location = data.get('Git') or data.get('Filesystem') or {}
            file_path = location.get('file') or 'unknown'

            # Get detector info
            detector_name = finding.get('DetectorName', 'Unknown')
            raw_secret = finding.get('Raw', '')

            # Determine severity based on verification
            verified = finding.get('Verified', False)
            severity = 'critical' if verified else 'high'

            # Get secret type
            secret_type = self._identify_secret_type(detector_name, raw_secret)

            vuln = {
                'file_path': file_path,
                'line_start': location.get('line') or 0,
                'line_end': location.get('line') or 0,
                'severity': severity,
                'category': f"secret-{secret_type}",
                'owasp_category': 'A07',  # Identification and Authentication Failures
                'title': f"Secret Detected: {detector_name}",
                'description': self._build_description(detector_name, verified),
                'code_snippet': self._redact_secret(raw_secret),
                'cwe': 'CWE-798',  # Use of Hard-coded Credentials
                'detected_by': 'TruffleHog',
                'verified': verified,
                # Set if the provider could not be asked: then "unverified" says nothing
                'verification_failed': bool(finding.get('VerificationError')),
                'secret_type': secret_type,
                # Only for matching; removed before the finding leaves this class
                '_key': (file_path, detector_name, raw_secret or finding.get('Redacted') or location.get('line')),
                '_secret': raw_secret,
                'extra_data': {
                    'commit': data.get('Git', {}).get('commit', ''),
                    'author': data.get('Git', {}).get('email', ''),
                    'timestamp': data.get('Git', {}).get('timestamp', '')
                }
            }

            return vuln

        except Exception as e:
            scan_problem(f"Error parsing TruffleHog finding: {str(e)}")
            return None

    def _identify_secret_type(self, detector_name: str, secret: str) -> str:
        """Identify the type of secret"""
        detector_lower = detector_name.lower()

        if 'aws' in detector_lower:
            return 'aws_credentials'
        elif 'github' in detector_lower:
            return 'github_token'
        elif 'slack' in detector_lower:
            return 'slack_token'
        elif 'stripe' in detector_lower:
            return 'stripe_key'
        elif 'private key' in detector_lower or 'ssh' in detector_lower:
            return 'private_key'
        elif 'password' in detector_lower:
            return 'password'
        elif 'api' in detector_lower or 'key' in detector_lower:
            return 'api_key'
        elif 'token' in detector_lower:
            return 'auth_token'
        elif 'database' in detector_lower or 'connection' in detector_lower:
            return 'database_credentials'
        else:
            return 'unknown_secret'

    def _build_description(self, detector_name: str, verified: bool) -> str:
        """Build detailed description for secret finding"""
        status = "VERIFIED AND ACTIVE" if verified else "UNVERIFIED"

        description = f"""A secret was detected using the {detector_name} detector.

**Status**: {status}

**Risk Level**: {'CRITICAL - This secret has been verified to be valid and active' if verified else 'HIGH - This appears to be a valid secret but has not been verified'}

**Immediate Actions Required**:
1. Rotate the compromised credential immediately
2. Review access logs for unauthorized usage
3. Update all systems using this credential
4. Add the secret to .gitignore or use a secret manager
5. Consider using environment variables or AWS Secrets Manager

**Prevention**:
- Use pre-commit hooks to prevent secret commits
- Implement secret scanning in CI/CD pipeline
- Use secret management tools (HashiCorp Vault, AWS Secrets Manager)
- Regular secret rotation policy
"""
        return description

    def _redact_secret(self, secret: str) -> str:
        """Redact secret for display (show first/last few chars only)"""
        if len(secret) <= 10:
            return '*' * len(secret)

        # Show first 3 and last 3 characters
        return f"{secret[:3]}{'*' * (len(secret) - 6)}{secret[-3:]}"
