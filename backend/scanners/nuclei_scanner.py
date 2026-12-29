"""Nuclei: community templates run against a live target, or over a checkout's files."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import subprocess
from typing import Any
from urllib.parse import urlparse

from scanners.problems import output_of, scan_problem
from utils import scanner_proc
from utils.redact_text import redact

logger = logging.getLogger(__name__)

_INSTALLED_AT = ("/usr/local/bin/nuclei", "/opt/homebrew/bin/nuclei")
# -no-interactsh: Nuclei otherwise registers with its maker's public callback servers and
# makes the target call them, which tells a third party what is being tested.
# -disable-update-check: it otherwise downloads new templates in the middle of a scan.
_QUIET = ("-jsonl", "-silent", "-no-color", "-disable-update-check", "-no-interactsh")


def _templates_root() -> str:
    return os.environ.get("FORTKNOXX_NUCLEI_TEMPLATES") or os.path.expanduser("~/nuclei-templates")


def _nuclei_binary() -> str | None:
    return shutil.which("nuclei") or next((p for p in _INSTALLED_AT if os.path.exists(p)), None)


def _results(output: str) -> list[dict[str, Any]]:
    """One JSON object per line; a line that isn't one is a result we would be losing."""
    results, unreadable = [], 0
    for line in filter(str.strip, output.splitlines()):
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            unreadable += 1
            continue
        if isinstance(raw, dict):
            results.append(raw)
        else:
            unreadable += 1
    if unreadable:
        scan_problem("%d lines of Nuclei's output could not be read", unreadable)
    return results


def _common(raw: dict[str, Any]) -> dict[str, Any]:
    """Several results of one template differ only in the matcher, so the title names it."""
    info = raw.get("info") or {}
    name, matcher = info.get("name") or "Nuclei finding", raw.get("matcher-name") or ""
    severity = (info.get("severity") or "info").lower()
    return {
        "title": f"{name}: {matcher}" if matcher else name,
        "description": info.get("description") or "",
        "severity": "info" if severity == "unknown" else severity,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "nuclei",
        "template_id": raw.get("template-id", ""),
        "matcher_name": matcher,
    }


def _first(raw: dict[str, Any], key: str) -> str | None:
    values = ((raw.get("info") or {}).get("classification") or {}).get(key) or []
    return str(values[0]).upper() if values else None


def _file_finding(raw: dict[str, Any], repo_path: str) -> dict[str, Any]:
    found = str((raw.get("extracted-results") or [""])[0])
    # What a key template extracts is the key itself.
    secret = "/keys/" in str(raw.get("template") or "")
    return {
        **_common(raw),
        "file_path": os.path.relpath(raw.get("matched-at") or repo_path, repo_path),
        "code_snippet": "[secret not shown]" if secret and found else redact(found)[:500],
        "category": "secrets" if secret else "Configuration",
        "cve": _first(raw, "cve-id"),
        "owasp_category": "A07" if secret else "A05",
        "cwe": _first(raw, "cwe-id") or ("CWE-798" if secret else "CWE-16"),
    }


def _live_finding(raw: dict[str, Any], target_url: str) -> dict[str, Any]:
    matched = raw.get("matched-at") or raw.get("url") or target_url
    return {
        **_common(raw),
        "file_path": (urlparse(matched).path or "/").rstrip("/") or "/",
        "url": matched,
        "category": "DAST",
        "type": raw.get("template-id", ""),
        "evidence": ", ".join(raw.get("extracted-results") or [])[:200],
        "cwe": _first(raw, "cwe-id"),
        "owasp_category": "A05:2021 - Security Misconfiguration",
    }


async def scan(repo_path: str) -> list[dict[str, Any]]:
    """Nuclei's ``file`` templates over a checkout.

    Without ``-file`` Nuclei takes the path for a web address and can find nothing.
    """
    binary, templates = _nuclei_binary(), os.path.join(_templates_root(), "file")
    if not binary:
        scan_problem("Nuclei is not installed")
        return []
    if not os.path.isdir(templates):
        scan_problem("Nuclei's file templates are not installed")
        return []
    cmd = [binary, "-target", repo_path, "-file", "-t", templates, *_QUIET]
    cmd += ["-severity", "critical,high,medium"]
    try:
        result = await asyncio.to_thread(
            scanner_proc.run,
            cmd,
            needs_network=False,
            checkout=repo_path,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        scan_problem("Nuclei scan timed out")
        return []
    except (OSError, RuntimeError) as exc:
        scan_problem("Nuclei scan failed: %s", exc)
        return []
    findings = [_file_finding(raw, repo_path) for raw in _results(output_of(result, "Nuclei"))]
    logger.info("Nuclei found %d issues in files", len(findings))
    return findings


async def scan_url(target_url: str, templates: list[str], *, timeout_s: int = 600) -> list[dict[str, Any]]:
    """Run allowlisted Nuclei templates against a LIVE target.

    ``templates`` must already be validated by ``services.recon_guard``.
    """
    binary = _nuclei_binary()
    if not binary:
        scan_problem("Nuclei not installed — live recon skipped")
        return []
    # Templates may follow redirects; without this flag they do so to any host, outside the scan's scope.
    cmd = [binary, "-u", target_url, *_QUIET, "-follow-host-redirects"]
    cmd += ["-rate-limit", "50", "-timeout", "5"]
    cmd += ["-severity", "info,low,medium,high,critical"]
    for template in templates:
        cmd += ["-t", os.path.join(_templates_root(), template)]
    proc = await scanner_proc.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, needs_network=True
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError:
        proc.kill()
        scan_problem("Nuclei live scan timed out after %ss", timeout_s)
        return []
    if proc.returncode != 0:
        scan_problem("Nuclei exited %s: %s", proc.returncode, err.decode(errors="replace")[-1000:])
    findings = [_live_finding(raw, target_url) for raw in _results(out.decode(errors="replace"))]
    logger.info("Nuclei live scan produced %d findings", len(findings))
    return findings
