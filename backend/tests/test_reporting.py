"""Unit tests for EPSS lookup + blame attribution."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

from services import blame
from services.epss import epss_for_cve

# --------------------------------------------------------------------------- epss


def test_epss_ignores_non_cve_ids_without_a_network_call():
    assert asyncio.run(epss_for_cve("GHSA-xxxx")) == 0.0
    assert asyncio.run(epss_for_cve("")) == 0.0


def test_epss_uses_a_fresh_cache_entry():
    import datetime as dt

    cache = AsyncMock()
    cache.find_one.return_value = {"score": 0.42, "fetched_at": dt.datetime.now(dt.UTC)}
    db = {"epss_cache": cache}
    assert asyncio.run(epss_for_cve("CVE-2024-0001", db=db)) == 0.42


# --------------------------------------------------------------------------- blame


def _git_repo_with_blame(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "alice@example.com"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Alice"], check=True)
    (tmp_path / "vuln.py").write_text("a = 1\nbad_sql_query = 'SELECT * FROM t'\nc = 3\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "vuln.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-q", "-m", "init"], check=True)
    return tmp_path


def test_attribute_returns_owner(tmp_path):
    repo = _git_repo_with_blame(tmp_path)
    info = blame.attribute(str(repo), "vuln.py", 2)
    assert info is not None
    assert info["owner_email"] == "alice@example.com"
    assert info["owner_name"] == "Alice"
    assert info["last_modified_unix"]


def test_attribute_returns_none_when_file_missing(tmp_path):
    repo = _git_repo_with_blame(tmp_path)
    assert blame.attribute(str(repo), "no_such_file.py", 1) is None


def test_attribute_findings_annotates_in_place(tmp_path):
    repo = _git_repo_with_blame(tmp_path)
    findings = [{"file_path": "vuln.py", "line_start": 2}]
    blame.attribute_findings(findings, str(repo))
    assert findings[0]["owner_email"] == "alice@example.com"
