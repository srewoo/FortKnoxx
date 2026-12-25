"""Names and texts a pull request or a repository chooses must not change what a scan can record."""

from __future__ import annotations

import datetime as dt

import bson
import pytest

from engines.triage.dev_dependencies import mark_dev_only
from services.scan_aggregator import ScanAggregator
from services.scan_pipeline.refine import _ignore_rules


def _flaw(path: str) -> dict:
    return {"category": "dependency", "package_name": "jinja2", "package_version": "2.0",
            "file_path": path, "cve_id": "CVE-2000-1", "title": "flaw"}  # fmt: skip


@pytest.mark.parametrize("path", ["requirements-test.txt", "ci.txt", "docs.txt"])
def test_a_development_name_the_pull_request_chose_proves_nothing(tmp_path, path):
    assert mark_dev_only([_flaw(path)], str(tmp_path), frozenset({path})) == 0
    assert mark_dev_only([_flaw(path)], str(tmp_path)) == 1


def test_an_unstorable_justification_is_cleaned_and_shortened(tmp_path):
    folder = tmp_path / ".fortknoxx"
    folder.mkdir()
    expires = (dt.date.today() + dt.timedelta(days=30)).isoformat()
    (folder / "ignore.yml").write_text(
        f'rules:\n  - fingerprint: f\n    justification: "\\uD800{"x" * 5000}"\n    expires_at: {expires}\n'
    )
    _, ignored, _ = _ignore_rules([{"fingerprint": "f"}], str(tmp_path))
    reason = ignored[0]["suppressed_reason"]
    bson.encode({"reason": reason})
    assert len(reason) < 600


@pytest.mark.parametrize(
    ("level", "stored"), [("ERROR", "high"), ("WARNING", "warning"), ("INFO", "info"), ("HIGH", "high")]
)
def test_semgreps_error_level_is_a_high_severity(level, stored):
    aggregator = ScanAggregator(repo_id="r", scan_id="s")
    aggregator.add_semgrep([{"check_id": "c", "path": "a.py", "extra": {"severity": level, "message": "m"}}])
    assert aggregator.vulnerabilities[0]["severity"] == stored
