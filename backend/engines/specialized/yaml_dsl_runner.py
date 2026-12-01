"""Native Python YAML-DSL custom HTTP check runner (Nuclei-style `.fortknoxx/templates/*.yaml`)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx
import yaml

from services.target_guard import validate_target_url


def load_yaml_templates(directory: str | Path) -> list[dict[str, Any]]:
    root = Path(directory)
    if not root.is_dir():
        return []
    templates: list[dict[str, Any]] = []
    for yml in sorted(list(root.glob("*.yaml")) + list(root.glob("*.yml"))):
        loaded = yaml.safe_load(yml.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and loaded.get("id"):
            templates.append(loaded)
    return templates


def _match_response(resp: httpx.Response, matchers: list[dict[str, Any]], condition: str = "and") -> bool:
    if not matchers:
        return False
    results: list[bool] = []
    for m in matchers:
        m_type = m.get("type", "word")
        if m_type == "status":
            results.append(resp.status_code in (m.get("status") or []))
        elif m_type == "word":
            part = str(resp.headers) if m.get("part") == "header" else resp.text
            words = m.get("words") or []
            results.append(all(w in part for w in words) if m.get("condition") == "and" else any(w in part for w in words))
        elif m_type == "regex":
            part = str(resp.headers) if m.get("part") == "header" else resp.text
            patterns = m.get("regex") or []
            results.append(any(re.search(p, part) is not None for p in patterns))
        else:
            results.append(False)
    return all(results) if condition == "and" else any(results)


async def run_yaml_templates(
    base_url: str,
    templates: list[dict[str, Any]],
    *,
    allow_private: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    verified_base = validate_target_url(base_url, allow_private=allow_private)
    findings: list[dict[str, Any]] = []

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    try:
        for tpl in templates:
            info = tpl.get("info") or {}
            http_specs = tpl.get("http") or []
            for spec in http_specs:
                method = str(spec.get("method", "GET")).upper()
                for rel_path in spec.get("path") or ["/"]:
                    target = urljoin(verified_base.rstrip("/") + "/", str(rel_path).lstrip("/"))
                    resp = await client.request(method, target, headers=spec.get("headers"))
                    if _match_response(resp, spec.get("matchers") or [], spec.get("matchers-condition", "and")):
                        findings.append(
                            {
                                "title": info.get("name", tpl["id"]),
                                "severity": str(info.get("severity", "medium")).lower(),
                                "category": f"yaml-dsl:{tpl['id']}",
                                "owasp_category": info.get("owasp_category", "A05"),
                                "cwe": info.get("cwe", "CWE-200"),
                                "wstg_id": info.get("wstg_id", "WSTG-CONF-05"),
                                "description": info.get("description", f"Matched YAML template {tpl['id']} at {target}."),
                                "file_path": target,
                                "line_start": 1,
                                "line_end": 1,
                                "detected_by": "YamlDslRunner",
                            }
                        )
    finally:
        if owns:
            await client.aclose()
    return findings
