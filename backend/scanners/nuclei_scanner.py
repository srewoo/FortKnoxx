"""
Nuclei Scanner - Template-based vulnerability scanning
Fast and customizable vulnerability scanner using community templates

Detects:
- Known CVEs and vulnerabilities
- Misconfigurations
- Exposed panels and services
- Security headers
- Technology-specific vulnerabilities
"""

import logging
import subprocess
import json
import os
from typing import List, Dict

logger = logging.getLogger(__name__)


async def scan(repo_path: str) -> List[Dict]:
    """
    Run Nuclei scanner for template-based vulnerability detection

    Note: Nuclei primarily scans running applications/URLs
    For static code scanning, we'll scan for configuration files
    and known vulnerability patterns
    """
    try:
        # Check if nuclei is installed
        if not os.path.exists("/usr/local/bin/nuclei") and not os.path.exists("/opt/homebrew/bin/nuclei"):
            logger.warning("Nuclei not found, skipping scan. Install with: brew install nuclei or go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
            return []

        # Scan for configuration and infrastructure files
        config_patterns = [
            "docker-compose.yml",
            "Dockerfile",
            "kubernetes/*.yaml",
            "k8s/*.yaml",
            ".github/workflows/*.yml",
            "*.conf",
            "nginx.conf",
            "apache2.conf",
        ]

        cmd = [
            "nuclei",
            "-target", repo_path,
            "-tags", "config,exposure,misconfiguration",
            "-severity", "critical,high,medium",
            "-jsonl",  # Changed from -json to -jsonl (new format)
            "-silent",
        ]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if not result.stdout:
            logger.info("Nuclei scan completed with no findings")
            return []

        issues = []
        for line in result.stdout.strip().split('\n'):
            if not line:
                continue

            try:
                finding = json.loads(line)

                issue = {
                    "title": finding.get("info", {}).get("name", "Nuclei finding"),
                    "description": finding.get("info", {}).get("description", ""),
                    "severity": finding.get("info", {}).get("severity", "medium"),
                    "file_path": finding.get("matched-at", repo_path),
                    "line_start": 1,
                    "line_end": 1,
                    "code_snippet": finding.get("extracted-results", [""])[0] if finding.get("extracted-results") else "",
                    "detected_by": "nuclei",
                    "category": "Configuration",
                    "template_id": finding.get("template-id", ""),
                    "matcher_name": finding.get("matcher-name", ""),
                    "cve": finding.get("info", {}).get("classification", {}).get("cve-id", [""])[0] if finding.get("info", {}).get("classification", {}).get("cve-id") else None,
                    "owasp_category": "A05",  # Security Misconfiguration
                    "cwe": "CWE-16",  # Configuration
                }
                issues.append(issue)

            except json.JSONDecodeError:
                logger.warning(f"Failed to parse Nuclei output line: {line[:100]}")
                continue

        logger.info(f"Nuclei found {len(issues)} configuration issues")
        return issues

    except subprocess.TimeoutExpired:
        logger.error("Nuclei scan timed out")
        return []
    except FileNotFoundError:
        logger.warning("Nuclei binary not found")
        return []
    except Exception as e:
        logger.error(f"Nuclei scan failed: {str(e)}")
        return []


def _templates_root() -> str:
    return os.environ.get("FORTKNOXX_NUCLEI_TEMPLATES") or os.path.expanduser("~/nuclei-templates")


def _nuclei_binary() -> str | None:
    import shutil

    return shutil.which("nuclei") or next(
        (p for p in ("/usr/local/bin/nuclei", "/opt/homebrew/bin/nuclei") if os.path.exists(p)), None
    )


def _live_finding(raw: Dict, target_url: str) -> Dict:
    from urllib.parse import urlparse

    info = raw.get("info", {}) or {}
    classification = info.get("classification") or {}
    cwe_ids = classification.get("cwe-id") or []
    matched = raw.get("matched-at") or raw.get("url") or target_url
    path = urlparse(matched).path or "/"
    severity = (info.get("severity") or "info").lower()
    return {
        "title": info.get("name", "Nuclei finding"),
        "description": info.get("description", ""),
        "severity": "info" if severity == "unknown" else severity,
        "file_path": path.rstrip("/") or "/",
        "url": matched,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "nuclei",
        "category": "DAST",
        "type": raw.get("template-id", ""),
        "template_id": raw.get("template-id", ""),
        "matcher_name": raw.get("matcher-name", ""),
        "evidence": ", ".join(raw.get("extracted-results") or [])[:200],
        "cwe": cwe_ids[0].upper() if cwe_ids else None,
        "owasp_category": "A05:2021 - Security Misconfiguration",
    }


async def scan_url(target_url: str, templates: List[str], *, timeout_s: int = 600) -> List[Dict]:
    """Run allowlisted Nuclei templates against a LIVE target.

    ``scan()`` above only ever pointed Nuclei at a repo directory, so the
    "recon" scan type validated templates and then never sent a request.
    ``templates`` must already be validated by ``services.recon_guard``.
    """
    import asyncio

    binary = _nuclei_binary()
    if not binary:
        logger.error("Nuclei not installed — live recon skipped")
        return []
    root = _templates_root()
    cmd = [binary, "-u", target_url, "-jsonl", "-silent", "-disable-update-check",
           "-rate-limit", "50", "-timeout", "5", "-severity", "info,low,medium,high,critical"]
    for tpl in templates:
        cmd += ["-t", os.path.join(root, tpl)]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError:
        proc.kill()
        logger.error("Nuclei live scan timed out after %ss", timeout_s)
        return []
    if proc.returncode != 0:
        logger.error("Nuclei exited %s: %s", proc.returncode, err.decode(errors="replace")[-1000:])
    findings = []
    for line in out.decode(errors="replace").splitlines():
        try:
            findings.append(_live_finding(json.loads(line), target_url))
        except json.JSONDecodeError:
            continue
    logger.info("Nuclei live scan produced %d findings", len(findings))
    return findings
