"""
njsscan Scanner - JavaScript / Node.js / React Native SAST
Pattern-based static analysis from the MobSF team.

Mirrors the module-style contract used by gosec_scanner / brakeman_scanner:
an async ``scan(repo_path)`` returning a list of vuln-shaped dicts, with a
graceful ``[]`` when the binary is missing, the repo has no JS/TS sources,
or anything goes wrong.
"""

import asyncio
import logging
import os
import shutil
import subprocess

from scanners import njsscan_engine
from scanners.inline_suppression import suppression_fields
from utils import scanner_proc

logger = logging.getLogger(__name__)

# njsscan groups findings under these top-level keys; each maps a rule id
# to {"files": [...], "metadata": {...}}.
_RESULT_SECTIONS = ("nodejs", "templates", "secrets")

# Together below the pipeline's own limit per scanner, so that the real reason is reported.
TIMEOUT_S = 1200
TEMPLATE_TIMEOUT_S = 300

_JS_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")


async def scan(repo_path: str) -> list[dict]:
    """
    Run njsscan against a JavaScript / Node.js / React Native codebase.

    njsscan detects:
    - SQL / NoSQL injection
    - Command injection
    - Server-side template injection
    - Path traversal
    - Weak crypto / hardcoded secrets
    - Insecure Express / framework configuration
    """
    try:
        if not _is_njsscan_installed():
            logger.warning("njsscan not found, skipping scan. Install: pip install njsscan")
            return []

        if not _has_js_files(repo_path):
            logger.info("No JavaScript/TypeScript files found in repository")
            return []

        issues = _parse_results(await asyncio.to_thread(_run, repo_path))
        logger.info(f"njsscan found {len(issues)} JS/Node security issues")
        return issues

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("njsscan timed out") from exc


def _run(repo_path: str) -> dict:
    """Both halves of an njsscan report: ``nodejs`` (code) and ``templates``."""
    from services.scan_pipeline.core_runners import resolve_semgrep

    njsscan, semgrep = shutil.which("njsscan"), resolve_semgrep()
    if not njsscan or not semgrep:
        raise RuntimeError("njsscan needs a working Semgrep")
    info = njsscan_engine.about(njsscan)
    return {
        "nodejs": njsscan_engine.scan_code(semgrep, repo_path, info, TIMEOUT_S),
        "templates": njsscan_engine.scan_templates(njsscan, repo_path, info, TEMPLATE_TIMEOUT_S),
    }


def _parse_results(data: dict) -> list[dict]:
    """Flatten njsscan's nested rule->files structure into vuln dicts."""
    issues: list[dict] = []
    for section in _RESULT_SECTIONS:
        rules = data.get(section)
        if not isinstance(rules, dict):
            continue
        for rule_id, detail in rules.items():
            if not isinstance(detail, dict):
                continue
            metadata = detail.get("metadata", {}) or {}
            for file_entry in detail.get("files", []) or []:
                issues.append(_to_vuln(rule_id, metadata, file_entry))
    return issues


def _to_vuln(rule_id: str, metadata: dict, file_entry: dict) -> dict:
    """Convert one njsscan match into the internal vuln dict."""
    match_lines = file_entry.get("match_lines") or [0, 0]
    if not isinstance(match_lines, list) or len(match_lines) < 2:
        match_lines = [0, 0]

    description = metadata.get("description", "Security issue detected")
    owasp_raw = metadata.get("owasp", "")

    return {
        "title": f"JS Security: {rule_id.replace('_', ' ')}",
        "description": description,
        "severity": _map_severity(metadata.get("severity", "WARNING")),
        "file_path": file_entry.get("file_path", ""),
        "line_start": match_lines[0],
        "line_end": match_lines[1],
        "code_snippet": file_entry.get("match_string", "") or "",
        "detected_by": "njsscan",
        "category": rule_id,
        "rule_id": rule_id,
        "cwe": _format_cwe(metadata.get("cwe", "")),
        "owasp_category": _map_owasp(owasp_raw, description),
        **suppression_fields(file_entry),
    }


def _is_njsscan_installed() -> bool:
    """Check if njsscan is installed."""
    try:
        result = scanner_proc.run(
            ["njsscan", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            needs_network=False,
        )
        return result.returncode == 0
    except Exception:
        return False


def _has_js_files(repo_path: str) -> bool:
    """Check if repository contains JS/TS sources."""
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "dist", "build")]
        for file in files:
            if file.endswith(_JS_EXTENSIONS):
                return True
    return False


def _map_severity(severity: str) -> str:
    """Map njsscan severity (ERROR/WARNING/INFO) to standard levels."""
    mapping = {
        "ERROR": "high",
        "WARNING": "medium",
        "INFO": "low",
    }
    return mapping.get(str(severity).upper(), "medium")


def _format_cwe(cwe: str) -> str:
    """njsscan emits e.g. 'CWE-89: Improper Neutralization...'. Keep the id."""
    if not cwe:
        return ""
    return str(cwe).split(":")[0].strip()


def _map_owasp(owasp_raw: str, description: str) -> str:
    """Map njsscan's OWASP tag (e.g. 'a1: Injection') to our bucket codes."""
    text = f"{owasp_raw} {description}".lower()
    if any(word in text for word in ["injection", "sql", "command", "ssti", "template"]):
        return "A03"
    if any(word in text for word in ["xss", "cross-site"]):
        return "A03"
    if any(word in text for word in ["broken auth", "authentication", "session"]):
        return "A07"
    if any(word in text for word in ["crypto", "sensitive data", "hash", "cipher"]):
        return "A02"
    if any(word in text for word in ["access control", "authorization", "path traversal"]):
        return "A01"
    if any(word in text for word in ["ssrf", "request forgery"]):
        return "A10"
    if any(word in text for word in ["deserial"]):
        return "A08"
    return "A05"
