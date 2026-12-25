"""KICS (Checkmarx, Apache-2.0) — IaC misconfiguration scanner (SIE spec §5.1, IaC secondary).

Covers Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, Ansible,
OpenAPI and more. Output contract (``results.json``)::

    {"queries": [{"query_name", "query_id", "severity", "platform", "category",
                  "description", "cwe"?, "files": [{"file_name", "line", "issue_type",
                  "expected_value", "actual_value", "similarity_id"}]}]}

Raises on execution errors so the scan is recorded PARTIAL, never "clean".
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from utils import scanner_proc
from utils.checkout_view import checkout_view, without_names

_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info", "TRACE": "info"}
_TIMEOUT_S = 900


def parse_kics_results(data: dict[str, Any], repo_path: str) -> list[dict[str, Any]]:
    root = os.path.realpath(repo_path)
    findings: list[dict[str, Any]] = []
    for query in data.get("queries") or []:
        severity = _SEVERITY.get(str(query.get("severity", "")).upper(), "medium")
        cwe = query.get("cwe")
        for hit in query.get("files") or []:
            raw = str(hit.get("file_name", ""))
            abs_path = os.path.realpath(raw if os.path.isabs(raw) else os.path.join(root, raw))
            rel = os.path.relpath(abs_path, root) if abs_path.startswith(root) else raw
            line = int(hit.get("line") or 1)
            expected, actual = hit.get("expected_value", ""), hit.get("actual_value", "")
            findings.append(
                {
                    "title": f"KICS: {query.get('query_name', 'IaC misconfiguration')}",
                    "severity": severity,
                    "category": "iac-misconfiguration",
                    "owasp_category": "A05",
                    "cwe": f"CWE-{cwe}" if cwe and str(cwe).isdigit() else (cwe or "CWE-16"),
                    "description": f"{query.get('description', '')}\nExpected: {expected}\nActual: {actual}".strip(),
                    "file_path": rel,
                    "line_start": line,
                    "line_end": line,
                    "rule_id": query.get("query_id"),
                    "detected_by": "KICS",
                    "fix_recommendation": expected or None,
                    "references": [query["query_url"]] if query.get("query_url") else [],
                }
            )
    return findings


class KICSScanner:
    def __init__(self) -> None:
        self.kics_path = shutil.which("kics")

    async def is_available(self) -> bool:
        return self.kics_path is not None

    async def scan(self, repo_path: str) -> list[dict[str, Any]]:
        if not self.kics_path:
            raise RuntimeError("KICS not available")
        # A kics.config in the scanned folder can point KICS at the repository's own queries.
        with checkout_view(repo_path, without_names("kics.config")) as view:
            return await self._scan_view(view)

    async def _scan_view(self, repo_path: str) -> list[dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="fk_kics_") as out_dir:
            cmd = [
                self.kics_path,
                "scan",
                "-p",
                repo_path,
                "-o",
                out_dir,
                "--report-formats",
                "json",
                "--output-name",
                "results",
                "--no-progress",
                "--ignore-on-exit",
                "results",
            ]
            proc = await asyncio.to_thread(scanner_proc.run, cmd, capture_output=True, text=True, timeout=_TIMEOUT_S, needs_network=False, checkout=repo_path, writable=[out_dir])
            report = Path(out_dir) / "results.json"
            if proc.returncode != 0 or not report.is_file():
                raise RuntimeError(f"KICS exited {proc.returncode}: {proc.stderr[-300:]}")
            return parse_kics_results(json.loads(report.read_text()), repo_path)
