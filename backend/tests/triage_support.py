"""Drive the real refine() over a small checkout, with an in-memory database."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from api import deps
from services import contextual_risk
from services.scan_pipeline.refine import Refined, refine
from tests.api.memdb import MemDB

KEV_CVE = "CVE-2024-0001"
SINKS = "x = 0\n" * 10 + 'cur.execute("select " + a)\ny = 1\ncur.execute("delete " + b)\nz = 2\n'


@pytest.fixture
def offline(monkeypatch):
    """No model and no exploit-likelihood feed: the only outside calls refine() can make."""

    async def epss(*_: Any, **__: Any) -> float:
        return 0.0

    monkeypatch.setattr(contextual_risk, "_epss_for_cve", epss)
    monkeypatch.setattr(deps.state, "llm_orchestrator", None)


def database() -> MemDB:
    db = MemDB()
    db.kev_cache.docs.append(
        {"id": "catalog", "cves": [KEV_CVE], "fetched_at": datetime.now(UTC).isoformat()}
    )
    return db


def sqli(line: int, **extra: Any) -> dict[str, Any]:
    base = {
        "id": f"f{line}-{extra.get('detected_by', 'Semgrep')}-{extra.get('category', 'python.sqli')}",
        "scan_id": "s",
        "repo_id": "r",
        "file_path": "app.py",
        "line_start": line,
        "line_end": line,
        "severity": "high",
        "cwe": "CWE-89",
        "category": "python.sqli",
        "detected_by": "Semgrep",
        "title": "sqli",
        "description": "d",
        "code_snippet": "q",
    }
    return {**base, **extra}


async def run_refine(root: Path, findings: list[dict], db: Any) -> Refined:
    if not (root / "app.py").exists():
        (root / "app.py").write_text(SINKS)
    report = SimpleNamespace(record_scanner_result=lambda *a, **k: None)
    ctx = SimpleNamespace(repo_path=str(root), repo_id="r", scan_id="s", report=report)
    return await refine(findings, ctx, db)


def ignore_rule(family: str, why: str) -> str:
    """An ignore.yml with one rule narrow and dated enough to be accepted."""
    import datetime as dt

    until = dt.date.today() + dt.timedelta(days=30)
    return (
        f"rules:\n  - cwe_family: {family}\n    path_glob: app.py\n"
        f"    expires_at: {until}\n    justification: {why}\n"
    )
