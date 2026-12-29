"""Where the new fields, flag and comment word have to be known."""

from __future__ import annotations

from pathlib import Path

from api.schemas.scans import Scan, Vulnerability
from engines.feature_tiers import FEATURES, Tier
from engines.tiers import DEEP_ONLY_SCANNERS
from services.pull_requests.mutes import _without_mutes
from services.scan_categories import CATEGORY_FLAGS
from settings.models import ScannerSettings, UpdateScannerSettingsRequest

BACKEND = Path(__file__).resolve().parents[2]


def test_the_api_serves_the_trace_and_the_note():
    step = {"kind": "sink", "file_path": "a.py", "line": 1, "code": "q"}
    served = Vulnerability(
        repo_id="r", scan_id="s", file_path="a.py", line_start=1, line_end=1, severity="high",
        category="c", owasp_category="A03", title="t", description="d", detected_by="x",
        taint_trace=[step], trace_elided=3, cross_file=True, verifier_note="disputed",
    ).model_dump()  # fmt: skip
    assert served["taint_trace"] == [step]
    assert (served["trace_elided"], served["cross_file"], served["verifier_note"]) == (3, True, "disputed")


def test_the_scan_serves_what_the_analysis_covered():
    summary = {"engine": "opengrep 2.2.0", "languages": ["Java"], "gaps": []}
    assert Scan(repo_id="r", cross_file=summary).model_dump()["cross_file"] == summary


def test_the_flag_is_off_experimental_deep_only_and_part_of_sast():
    assert ScannerSettings().enable_cross_file is False
    assert UpdateScannerSettingsRequest(enable_cross_file=True).enable_cross_file is True
    assert FEATURES["enable_cross_file"].tier is Tier.EXPERIMENTAL
    assert "enable_cross_file" in DEEP_ONLY_SCANNERS
    assert "enable_cross_file" in CATEGORY_FLAGS["sast"]


def test_a_pull_request_cannot_add_the_engines_own_mute_comment():
    assert "noopengrep" not in _without_mutes("query(x)  # noopengrep")


def test_the_scan_stores_the_summary():
    assert (
        'completion["cross_file"] = ctx.cross_file'
        in (BACKEND / "services/scan_pipeline/runner.py").read_text()
    )
