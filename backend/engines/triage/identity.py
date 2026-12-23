"""A stable identity for a finding, so a human's decision survives the next scan.

Code findings are identified by file, weakness and the surrounding source lines,
not by line number: code added above doesn't change the identity, editing the
code itself does (and the finding is then shown again).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .advisories import advisory_ids, is_dependency, package_of, primary_id
from .cwe_map import normalise_cwe

_CONTEXT = 2


def _context(finding: dict[str, Any], repo_path: str) -> str:
    line = finding.get("line_start")
    if isinstance(line, int) and line > 0:
        root = Path(repo_path).resolve()
        path = (root / str(finding.get("file_path") or "")).resolve()
        try:
            if path.is_relative_to(root) and path.is_file():
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                return "\n".join(lines[max(0, line - 1 - _CONTEXT) : line + _CONTEXT])
        except OSError:
            pass
    return f"{finding.get('title')}|{line}|{finding.get('code_snippet') or ''}"


def finding_identity(finding: dict[str, Any], repo_path: str) -> str:
    if is_dependency(finding):
        name, version = package_of(finding)
        raw = f"dep|{name}|{version}|{primary_id(advisory_ids(finding)) or finding.get('title')}"
    else:
        weakness = normalise_cwe(finding.get("cwe")) or finding.get("rule_id") or finding.get("category")
        code = re.sub(r"\s+", " ", _context(finding, repo_path)).strip()
        raw = f"code|{finding.get('file_path')}|{finding.get('url') or ''}|{weakness}|{code}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def set_identities(findings: list[dict[str, Any]], repo_path: str) -> None:
    for finding in findings:
        finding["fingerprint"] = finding_identity(finding, repo_path)
