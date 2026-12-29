"""Scanner contract tests: real binaries against known-vulnerable fixtures.

They run the production code path (catalogue spec -> tracked runner ->
aggregator) so a wrapper that crashes, mis-parses or silently returns
nothing fails here. Opt-in because they need the real tools:

    FORTKNOXX_CONTRACT=1 pytest tests/contract -q
    FORTKNOXX_CONTRACT_STRICT=1   a missing tool fails instead of skipping (nightly CI)
    FORTKNOXX_CONTRACT_ALLOW_MISSING=a,b  tools that may be absent even in strict mode
    FORTKNOXX_CONTRACT_OFFLINE=1  skip cases that need a vulnerability DB or registry
    FORTKNOXX_CONTRACT_OUT=<dir>  write each scanner's normalised findings as JSON
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path

import pytest

from scanner_contracts.cases import CASES, Case
from scanner_contracts.check import run_case
from services.scan_pipeline import collect

pytestmark = pytest.mark.skipif(
    os.environ.get("FORTKNOXX_CONTRACT") != "1", reason="contract tests need real scanner binaries"
)
SPECS = {spec.name: spec for spec in collect.ALL_SCANNERS}


def _skip_reason(case: Case) -> str | None:
    missing = [v for v in case.requires_env if not os.environ.get(v)]
    if missing:
        return f"needs {', '.join(missing)}"
    if case.network and os.environ.get("FORTKNOXX_CONTRACT_OFFLINE") == "1":
        return "needs network (vulnerability DB or registry)"
    return None


def _dump(case: Case, findings: list[dict]) -> None:
    out = os.environ.get("FORTKNOXX_CONTRACT_OUT")
    if not out:
        return
    keep = ("title", "file_path", "line_start", "severity", "rule_id", "cwe", "detected_by")
    rows = sorted(({k: f.get(k) for k in keep} for f in findings), key=lambda r: json.dumps(r, default=str))
    Path(out).mkdir(parents=True, exist_ok=True)
    (Path(out) / f"{case.scanner}.json").write_text(json.dumps(rows, indent=1, default=str))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.scanner)
def test_scanner_contract(case: Case, tmp_path: Path) -> None:
    if reason := _skip_reason(case):
        pytest.skip(reason)
    spec = SPECS[case.scanner]
    variable, _, program = case.binary.partition(":")
    found = not case.binary or shutil.which(os.environ.get(variable) or program)
    if not found or not asyncio.run(spec.is_available()):
        allowed = {n.strip() for n in os.environ.get("FORTKNOXX_CONTRACT_ALLOW_MISSING", "").split(",")}
        if os.environ.get("FORTKNOXX_CONTRACT_STRICT") == "1" and case.scanner not in allowed:
            pytest.fail(f"{case.scanner} is not installed in the contract environment")
        pytest.skip(f"{case.scanner} not installed")
    keys = {"snyk_token": os.environ["SNYK_TOKEN"]} if os.environ.get("SNYK_TOKEN") else {}
    verdict = asyncio.run(run_case(case, spec, tmp_path, keys))
    _dump(case, verdict.findings)
    sample = [(f.get("file_path"), f.get("title")) for f in verdict.findings[:5]]
    assert verdict.ok, f"{case.scanner}: {verdict.reason}; got {sample}"
