"""What went wrong inside a ZAP run is in its result, not only in its log.

The exit codes are ZAP's documented ones: 1 the plan had errors, 2 only warnings. The two summary headings
follow the Automation add-on's console output; no captured log was available, so a run whose text is not
recognised is still marked by its exit code.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from engines.api_testing.scan_support import run_status
from scanners.zap_dast_scanner import _coerce_auth
from tests.zap_support import Broker, config, report, scanner

FAILURES = (
    "Job spider started\nJob spider finished, time taken: 00:00:03\n"
    "Automation plan failures:\n\tJob openapi failed to access the API description\n"
)
WARNINGS = "Automation plan warnings:\n\tJob requestor expected a 200 response\n"


def _scan(monkeypatch, tmp_path, **broker):
    zap = scanner(monkeypatch, Broker(tmp_path, **broker))
    findings = asyncio.run(zap.scan_with_config(config()))
    return findings, run_status(zap)


def test_a_failed_job_makes_the_run_partial_with_its_reason(monkeypatch, tmp_path):
    findings, result = _scan(monkeypatch, tmp_path, returncode=1, body=report(1), stdout=FAILURES)
    assert len(findings) == 1 and result["status"] == "partial"
    assert "Job openapi failed to access the API description" in result["reason"]


def test_an_error_exit_without_readable_text_is_still_partial(monkeypatch, tmp_path):
    _, result = _scan(monkeypatch, tmp_path, returncode=1, stdout="something else")
    assert result["status"] == "partial" and "exit code 1" in result["reason"]


def test_warnings_are_listed(monkeypatch, tmp_path):
    _, result = _scan(monkeypatch, tmp_path, returncode=2, stdout=WARNINGS)
    assert result["status"] == "completed"
    assert result["warnings"] == ["Job requestor expected a 200 response"]


@pytest.mark.parametrize("body", ["", '{"site": [ {"alerts": [', "[]"])
def test_an_unreadable_report_is_a_failed_run(monkeypatch, tmp_path, body):
    findings, result = _scan(monkeypatch, tmp_path, body=body)
    assert findings == [] and result["status"] == "failed" and "report" in result["reason"]


def test_a_report_with_no_site_is_not_a_completed_run(monkeypatch, tmp_path):
    _, result = _scan(monkeypatch, tmp_path, body=json.dumps({"site": []}))
    assert result["status"] == "partial" and "no site" in result["reason"]


def test_places_left_out_by_the_cap_are_said(monkeypatch, tmp_path):
    findings, result = _scan(monkeypatch, tmp_path, body=report(9, "SQL Injection"))
    assert len(findings) == 5 and result["status"] == "completed"
    assert any("SQL Injection" in w and "9" in w and "5" in w for w in result["warnings"])
    assert findings[0]["occurrences"] == 9 and len(findings[0]["affected_urls"]) == 9


@pytest.mark.parametrize(("setting", "expected"), [("12", 9), ("0", 9), ("2", 2)])
def test_the_cap_can_be_set(monkeypatch, tmp_path, setting, expected):
    monkeypatch.setenv("FORTKNOXX_ZAP_MAX_INSTANCES", setting)
    findings, _ = _scan(monkeypatch, tmp_path, body=report(9))
    assert len(findings) == expected


@pytest.mark.parametrize("setting", ["-1", "many"])
def test_a_cap_that_is_not_a_number_is_an_error(monkeypatch, setting):
    from scanners.zap import ZapScanConfig

    monkeypatch.setenv("FORTKNOXX_ZAP_MAX_INSTANCES", setting)
    with pytest.raises(ValueError, match="FORTKNOXX_ZAP_MAX_INSTANCES"):
        ZapScanConfig(target_url="http://app.test")


def test_the_login_is_not_repeated_in_a_warning(monkeypatch, tmp_path):
    out = "Automation plan warnings:\n\tJob requestor sent Bearer sup3r-secret-token\n"
    zap = scanner(
        monkeypatch,
        Broker(tmp_path, returncode=2, stdout=out),
        lambda request: __import__("httpx").Response(200),
    )
    asyncio.run(zap.scan_with_config(config(auth=_coerce_auth({"bearer_token": "sup3r-secret-token"}))))
    assert "sup3r" not in str(run_status(zap))
