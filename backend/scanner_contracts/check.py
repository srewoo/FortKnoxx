"""Run one scanner on its contract fixture and judge the result.

Shared by the contract tests (real binaries, nightly CI) and the runtime
canary (core scanners, before each scan).
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from .cases import Case


def write_repo(root: Path, case: Case) -> Path:
    repo = root / "repo"
    for rel, content in case.files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(content)
    if case.git:
        git = ["git", "-C", str(repo), "-c", "user.email=ci@example.invalid", "-c", "user.name=ci"]
        subprocess.run(["git", "init", "-q", str(repo)], check=True)  # noqa: S603,S607
        subprocess.run([*git, "add", "."], check=True)  # noqa: S603
        subprocess.run([*git, "commit", "-qm", "fixture"], check=True)  # noqa: S603
    return repo


def matches(finding: dict, case: Case) -> bool:
    if case.file_hint and case.file_hint not in str(finding.get("file_path", "")):
        return False
    text = " ".join(str(finding.get(k, "")) for k in ("title", "description", "rule_id", "cve_id")).lower()
    return not case.keywords or any(k in text for k in case.keywords)


@dataclass
class Verdict:
    ok: bool
    reason: str
    raw: list
    findings: list[dict]
    detail: dict[str, Any]


async def run_case(case: Case, spec: Any, root: Path, api_keys: dict | None = None) -> Verdict:
    """Run ``spec`` through the production tracked path on the case's fixture."""
    from services.scan_aggregator import ScanAggregator
    from services.scan_pipeline.collect import aggregate, run_spec
    from services.scan_pipeline.tracking import ScanContext
    from settings.models import ScannerSettings
    from utils.scanner_health import ScanExecutionReport

    ctx = ScanContext(
        repo_id="contract",
        scan_id="contract",
        repo_path=str(write_repo(root, case)),
        settings=ScannerSettings().model_copy(update={spec.flag: True} if spec.flag else {}),
        limits=SimpleNamespace(ai_scanner_timeout=600),
        repo_stats=SimpleNamespace(is_large_repo=False),
        report=ScanExecutionReport(scan_id="contract"),
        api_keys=api_keys or {},
    )
    raw = await run_spec(spec, ctx)
    detail = ctx.report.scanner_details[case.scanner]
    aggregator = ScanAggregator(repo_id="contract", scan_id="contract")
    aggregate(aggregator, {case.scanner: raw})
    findings = getattr(aggregator, case.bucket)
    if detail["status"] != "success":
        return Verdict(False, f"did not run cleanly: {detail.get('error_message')}", raw, findings, detail)
    if len(raw) < case.min_findings:
        return Verdict(False, "returned no findings on its known-vulnerable fixture", raw, findings, detail)
    if not findings:
        return Verdict(False, f"{len(raw)} raw results, none survived normalisation", raw, findings, detail)
    if not any(matches(f, case) for f in findings):
        return Verdict(
            False, f"no finding in {case.file_hint!r} mentioning {case.keywords}", raw, findings, detail
        )
    return Verdict(True, "ok", raw, findings, detail)
