"""Kubescape — Kubernetes manifest / Helm posture scanner (SIE spec §5.1, Kubernetes primary).

Scans local YAML only (``--keep-local``): no cluster access, nothing uploaded.
JSON contract used here::

    results[]   {resourceID, controls[] {controlID, name, status.status}}
    resources[] {resourceID, source.relativePath | source.path, object.kind / metadata.name}
    summaryDetails.controls[controlID].scoreFactor   (1-10 base score)

Severity follows Kubescape's own buckets: 1-3 low, 4-6 medium, 7-8 high, 9-10 critical.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from utils import scanner_proc

_TIMEOUT_S = 900


def _severity(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _resource_index(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for res in data.get("resources") or []:
        source = res.get("source") or {}
        obj = res.get("object") or {}
        index[res.get("resourceID", "")] = {
            "path": source.get("relativePath") or source.get("path") or "",
            "kind": obj.get("kind"),
            "name": (obj.get("metadata") or {}).get("name"),
        }
    return index


def parse_kubescape_results(data: dict[str, Any]) -> list[dict[str, Any]]:
    resources = _resource_index(data)
    scores = {
        cid: (c or {}).get("scoreFactor")
        for cid, c in ((data.get("summaryDetails") or {}).get("controls") or {}).items()
    }
    findings: list[dict[str, Any]] = []
    for result in data.get("results") or []:
        res = resources.get(result.get("resourceID", ""), {})
        label = "/".join(p for p in (res.get("kind"), res.get("name")) if p) or result.get("resourceID", "resource")
        for control in result.get("controls") or []:
            if (control.get("status") or {}).get("status") != "failed":
                continue
            cid = control.get("controlID", "")
            findings.append(
                {
                    "title": f"Kubescape {cid}: {control.get('name', 'Kubernetes misconfiguration')}",
                    "severity": _severity(scores.get(cid)),
                    "category": "kubernetes-misconfiguration",
                    "owasp_category": "A05",
                    "cwe": "CWE-16",
                    "description": f"{label} fails control {cid} ({control.get('name', '')}).",
                    "file_path": res.get("path") or "kubernetes-manifest",
                    "line_start": 1,
                    "line_end": 1,
                    "rule_id": cid,
                    "detected_by": "Kubescape",
                    "references": [f"https://hub.armosec.io/docs/{cid.lower()}"] if cid else [],
                }
            )
    return findings


class KubescapeScanner:
    def __init__(self) -> None:
        self.kubescape_path = shutil.which("kubescape")

    async def is_available(self) -> bool:
        return self.kubescape_path is not None

    async def scan(self, repo_path: str) -> list[dict[str, Any]]:
        if not self.kubescape_path:
            raise RuntimeError("Kubescape not available")
        with tempfile.TemporaryDirectory(prefix="fk_kubescape_") as out_dir:
            out = Path(out_dir) / "kubescape.json"
            cmd = [self.kubescape_path, "scan", repo_path, "--keep-local", "--format", "json", "--output", str(out)]
            proc = await asyncio.to_thread(scanner_proc.run, cmd, capture_output=True, text=True, timeout=_TIMEOUT_S, needs_network=True, checkout=repo_path, writable=[out_dir])
            if not out.is_file():
                raise RuntimeError(f"Kubescape exited {proc.returncode}: {proc.stderr[-300:]}")
            return parse_kubescape_results(json.loads(out.read_text()))
