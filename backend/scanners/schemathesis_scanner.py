"""
Schemathesis — property-based API fuzzing driven by an OpenAPI spec.

Pure DAST: needs a running service (``base_url``) and a spec (file or URL).
Targets Schemathesis 4.x (`st run SPEC --url BASE --report junit`); the
previous wrapper passed 3.x-only flags and parsed a JSON shape no version
ever produced, so it silently returned nothing.

Install (isolated):  python3.13 -m venv .tools/schemathesis && \
    .tools/schemathesis/bin/pip install schemathesis==4.20.3

Identities: ``scan_identities`` runs the suite once per auth profile and tags
each finding with the identity that produced it. That is NOT a cross-user
authorisation test (user A's token on user B's object) — those come from the
F6 probes. It does report *spec executability* per identity: the share of
operations for which at least one request reached a 2xx, read from the
NDJSON event log of requests actually sent.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import defusedxml.ElementTree as ET  # scanner output can carry hostile data

from scanners.problems import scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)

_TOOLS_BIN = Path(__file__).resolve().parent.parent / ".tools" / "schemathesis" / "bin" / "st"

# Schemathesis failure title → (severity, cwe, owasp, security?) .
# Contract mismatches are real API bugs but not vulnerabilities, so they
# are reported as "info" and kept out of the security severity counts.
_FAILURE_CLASSES: tuple[tuple[str, str, str, str, bool], ...] = (
    ("authentication declared but not enforced", "high", "CWE-287", "A07:2021 - Identification and Authentication Failures", True),
    ("api accepts requests without authentication", "high", "CWE-306", "A01:2021 - Broken Access Control", True),
    ("server error", "medium", "CWE-755", "A05:2021 - Security Misconfiguration", True),
    ("api accepted schema-violating request", "low", "CWE-20", "A04:2021 - Insecure Design", True),
    ("resource", "low", "CWE-404", "A04:2021 - Insecure Design", True),
    ("response violates schema", "info", "CWE-1068", "A04:2021 - Insecure Design", False),
    ("undocumented", "info", "CWE-1068", "A04:2021 - Insecure Design", False),
    ("missing content-type", "info", "CWE-1068", "A04:2021 - Insecure Design", False),
    ("malformed media type", "info", "CWE-1068", "A04:2021 - Insecure Design", False),
)
_FAILURE_TITLE = re.compile(r"^- (.+)$", re.MULTILINE)


class SchemathesisScanner:
    """Wrapper for the `schemathesis` (v4) CLI."""

    def __init__(self) -> None:
        env = os.environ.get("FORTKNOXX_SCHEMATHESIS_BIN")
        local = str(_TOOLS_BIN) if _TOOLS_BIN.exists() else None
        self.binary = env or local or shutil.which("st") or shutil.which("schemathesis")

    async def is_available(self) -> bool:
        return self.binary is not None

    async def scan(
        self,
        repo_path: str,
        base_url: str | None = None,
        spec_path: str | None = None,
        headers: dict[str, str] | None = None,
        max_examples: int = 25,
        timeout_s: int = 900,
    ) -> list[dict[str, Any]]:
        """Single-identity run; kept for callers that only need findings."""
        run = await self._run(repo_path, base_url, spec_path, headers, max_examples, timeout_s)
        return run[0] if run else []

    async def scan_identities(
        self,
        repo_path: str,
        identities: list[dict[str, Any]],
        base_url: str | None = None,
        spec_path: str | None = None,
        max_examples: int = 25,
        timeout_s: int = 900,
    ) -> dict[str, Any]:
        """Run once per ``{"name", "headers"}`` identity.

        Returns ``{"findings": [...], "executability": {name: {...}}}``. Each
        finding carries ``identity``. An identity whose run failed is reported
        with ``status: "error"`` rather than silently omitted.
        """
        findings: list[dict[str, Any]] = []
        executability: dict[str, dict[str, Any]] = {}
        for identity in identities or [{"name": "anonymous", "headers": {}}]:
            name = str(identity.get("name") or "anonymous")
            try:
                run = await self._run(
                    repo_path, base_url, spec_path, identity.get("headers") or None, max_examples, timeout_s
                )
            except scanner_proc.ScanProcessesStopped:  # the identities that finished keep their findings
                executability[name] = {"status": "error", "operations": 0, "reached_2xx": 0, "ratio": None}
                scan_problem("schemathesis was stopped before every identity had run")
                break
            if run is None:
                executability[name] = {"status": "error", "operations": 0, "reached_2xx": 0, "ratio": None}
                continue
            run_findings, stats = run
            for finding in run_findings:
                finding["identity"] = name
                finding["title"] = f"{finding['title']} (as {name})"
            findings.extend(run_findings)
            executability[name] = {"status": "completed", **stats}
        return {"findings": findings, "executability": executability}

    async def _run(
        self,
        repo_path: str,
        base_url: str | None,
        spec_path: str | None,
        headers: dict[str, str] | None,
        max_examples: int,
        timeout_s: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
        """One ``st run``. ``None`` means the run did not happen or produced no report."""
        if not await self.is_available():
            scan_problem("schemathesis not installed; API fuzzing skipped (see module docstring)")
            return None
        spec = spec_path or _autodetect_spec(repo_path)
        if not spec or not base_url:
            logger.info("schemathesis: needs both a spec and base_url (spec=%s)", bool(spec))
            return None

        api_base = _api_base_url(spec, base_url)
        with tempfile.TemporaryDirectory() as tmp:
            junit, events = Path(tmp) / "junit.xml", Path(tmp) / "events.ndjson"
            cmd = [
                self.binary, "run", spec, "--url", api_base,
                "--checks", "all", "--max-examples", str(max_examples),
                "--request-timeout", "10", "--report", "junit,ndjson",
                "--report-junit-path", str(junit), "--report-ndjson-path", str(events),
            ]
            for name, value in (headers or {}).items():
                cmd += ["--header", f"{name}: {value}"]
            proc = await scanner_proc.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                needs_network=True, writable=[tmp], readable=[spec] if os.path.isfile(spec) else []
            )
            try:
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
            except TimeoutError:
                proc.kill()
                scan_problem("schemathesis timed out after %ss", timeout_s)
                return None
            # Exit 1 = failures found (normal). Anything else with no report is an error.
            if not junit.exists():
                # Output is not logged verbatim: it can echo the --header values.
                scan_problem("schemathesis produced no report (exit %s)", proc.returncode)
                return None
            stats = parse_executability(events.read_text()) if events.exists() else _EMPTY_STATS
            return parse_junit(junit.read_text(), api_base), dict(stats)


_EMPTY_STATS: dict[str, Any] = {"operations": 0, "reached_2xx": 0, "ratio": None}


def parse_executability(ndjson_text: str) -> dict[str, Any]:
    """Share of operations with at least one 2xx response, from the NDJSON event log.

    Uses ``ScenarioFinished.recorder``: ``label`` is the operation
    (``"GET /users/{id}"``) and ``interactions`` holds every request sent.
    """
    seen: set[str] = set()
    ok: set[str] = set()
    for line in ndjson_text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        recorder = (event.get("ScenarioFinished") or {}).get("recorder") or {}
        label = recorder.get("label")
        interactions = recorder.get("interactions") or {}
        if not label or not interactions:
            continue
        seen.add(label)
        for interaction in interactions.values():
            status = ((interaction or {}).get("response") or {}).get("status_code") or 0
            if 200 <= int(status) < 300:
                ok.add(label)
                break
    ratio = round(len(ok) / len(seen), 3) if seen else None
    return {"operations": len(seen), "reached_2xx": len(ok), "ratio": ratio}


def parse_junit(xml_text: str, api_base: str) -> list[dict[str, Any]]:
    """One finding per (operation, failure class); JUnit is Schemathesis's stable format."""
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    root = ET.fromstring(xml_text)
    base_path = urlparse(api_base).path.rstrip("/")
    for case in root.iter("testcase"):
        operation = case.attrib.get("name", "")
        method, _, path = operation.partition(" ")
        for failure in case:
            if failure.tag not in ("failure", "error"):
                continue
            text = failure.attrib.get("message") or failure.text or ""
            for title in _FAILURE_TITLE.findall(text) or ["API failure"]:
                severity, cwe, owasp, security = _classify(title)
                key = (operation, title.lower())
                if key in findings:
                    continue
                findings[key] = {
                    "title": f"API {title.strip()}: {operation}",
                    "description": text[:1500],
                    "severity": severity,
                    "file_path": f"{base_path}{path}" or "/",
                    "url": f"{api_base.rstrip('/')}{path}",
                    "method": method,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "schemathesis",
                    "category": "DAST" if security else "api-contract",
                    "type": title.strip(),
                    "cwe": cwe,
                    "owasp_category": owasp,
                }
    return list(findings.values())


def _classify(title: str) -> tuple[str, str, str, bool]:
    low = title.lower()
    for needle, severity, cwe, owasp, security in _FAILURE_CLASSES:
        if needle in low:
            return severity, cwe, owasp, security
    return "info", "CWE-1068", "A04:2021 - Insecure Design", False


def _api_base_url(spec: str, base_url: str) -> str:
    """Join a relative ``servers[0].url`` (e.g. ``/b2b/v2``) onto the target."""
    try:
        import yaml

        if urlparse(spec).scheme in ("http", "https"):
            return base_url
        doc = yaml.safe_load(Path(spec).read_text())
        server = ((doc or {}).get("servers") or [{}])[0].get("url") or (doc or {}).get("basePath") or ""
    except Exception:  # noqa: BLE001 — fall back to the bare target
        return base_url
    if server.startswith(("http://", "https://")):
        return base_url  # never follow a spec off the registered target
    return urljoin(base_url.rstrip("/") + "/", server.lstrip("/")) if server else base_url


def _autodetect_spec(repo_path: str) -> str | None:
    """Find a likely OpenAPI / Swagger document in the repo root."""
    repo = Path(repo_path)
    for name in ("openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json"):
        path = repo / name
        if path.exists():
            return str(path)
    for path in list(repo.glob("*/openapi.*")) + list(repo.glob("*/swagger.*")):
        return str(path)
    return None
