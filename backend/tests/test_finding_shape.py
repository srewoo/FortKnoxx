"""Findings from scanners with their own field names must still be readable through the API."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from api.schemas import Vulnerability
from scanners import osv_scanner
from services.finding_shape import complete_finding
from services.scan_aggregator import ScanAggregator
from utils import scanner_proc

KUBE = {
    "id": "CIS-1.2.3",
    "title": "Ensure x",
    "description": "",
    "severity": "high",
    "scanner": "kube-bench",
}


@pytest.mark.parametrize(
    "raw", [KUBE, {}, {"title": None, "line_start": None, "severity": None, "file_path": None}]
)
def test_any_finding_becomes_readable(raw):
    aggregator = ScanAggregator(repo_id="r", scan_id="s")
    aggregator.add_enhanced_security([raw])
    Vulnerability(**aggregator.vulnerabilities[0])


def test_scanner_values_are_kept():
    done = complete_finding(KUBE)
    assert (done["detected_by"], done["category"]) == ("kube-bench", "CIS-1.2.3")
    full = {
        **{"title": "t", "description": "d", "category": "sqli", "owasp_category": "A03", "severity": "low"},
        **{"file_path": "a.py", "line_start": 3, "line_end": 9, "detected_by": "Bandit", "extra": 1},
    }
    assert complete_finding(full) == {**full, "evidence_level": "matched"}


@pytest.mark.asyncio
async def test_osv_finding(tmp_path, monkeypatch):
    vuln = {"id": "GHSA-1", "aliases": ["GO-1", "CVE-2026-1"], "summary": "Bypass", "details": "d"}
    package = {"package": {"name": "otel", "version": "1.44.0", "ecosystem": "Go"}, "vulnerabilities": [vuln]}
    report = {"results": [{"source": {"path": str(tmp_path / "go.mod")}, "packages": [package]}]}

    async def run(*_, **__):
        async def communicate():
            return json.dumps(report).encode(), b""

        return SimpleNamespace(communicate=communicate)

    monkeypatch.setattr(scanner_proc, "create_subprocess_exec", run)
    scanner = osv_scanner.OSVScanner()
    scanner.binary = "osv-scanner"
    found = (await scanner.scan(str(tmp_path)))[0]
    assert (found["file_path"], found["cve_id"]) == ("go.mod", "CVE-2026-1")
    assert (found["detected_by"], found["code_snippet"]) == ("OSV-Scanner", "otel@1.44.0")
