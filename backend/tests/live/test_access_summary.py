"""The access suite's summary is kept whole and decides the stage's status (access-checks/V2, api-testing-infra/N3)."""

from __future__ import annotations

import pytest

from tests.live.support import database, runs, scan, stored

USERS = {"auth_config": {"bearer_token": "a"}, "secondary_auth_config": {"bearer_token": "b"}}
CLEAN = {"tests_run": 3, "confirmed": 0, "needs_review": 0, "tests_errored": [], "test_data_left_at": []}


async def _run(monkeypatch, summary, findings=()):
    async def suite(db, **kwargs):
        return {"findings": list(findings), "summary": summary}

    monkeypatch.setattr("engines.api_testing.scan_access.run_access_suite", suite)
    db = database()
    return db, await scan(db, enable_access_suite=True, **USERS)


@pytest.mark.asyncio
async def test_should_store_the_whole_summary_of_a_clean_run(monkeypatch):
    summary = {**CLEAN, "identities": [{"name": "primary"}], "inconclusive": []}
    db, result = await _run(monkeypatch, summary)
    assert result["status"] == "completed"
    assert stored(db)["access_suite"] == summary


@pytest.mark.asyncio
async def test_should_mark_partial_when_tests_errored(monkeypatch):
    db, result = await _run(monkeypatch, {**CLEAN, "tests_errored": ["FK-BL001 /api/a/1"]})
    assert result["status"] == "partial"
    assert runs(db)["AccessSuite"]["status"] == "partial"
    assert runs(db)["AccessSuite"]["error"] == "1 access test(s) failed to run."


@pytest.mark.asyncio
async def test_should_warn_about_test_data_left_on_the_target(monkeypatch):
    summary = {
        **CLEAN,
        "test_data_left_at": ["https://app.example.com/api/things/9"],
        "canary_cleanup_failed": 2,
    }
    db, result = await _run(monkeypatch, summary)
    warnings = stored(db)["warnings"]
    assert any("left on the target" in w and "/api/things/9" in w for w in warnings)
    assert any("2 marked test object" in w for w in warnings)
    assert result["warnings"] == warnings


@pytest.mark.asyncio
async def test_should_list_tests_nothing_could_decide(monkeypatch):
    db, _ = await _run(
        monkeypatch, {**CLEAN, "inconclusive": [{"test": "FK-BL001", "reason": "login failed"}]}
    )
    assert any("1 access test(s) could not decide" in w for w in stored(db)["warnings"])


@pytest.mark.asyncio
async def test_should_not_call_a_suite_with_no_tests_completed(monkeypatch):
    db, result = await _run(monkeypatch, {**CLEAN, "tests_run": 0})
    assert result["status"] == "partial"
    assert runs(db)["AccessSuite"]["status"] == "not_run"


@pytest.mark.asyncio
async def test_should_record_a_crashed_suite_as_failed(monkeypatch):
    async def suite(db, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("engines.api_testing.scan_access.run_access_suite", suite)
    db = database()

    result = await scan(db, enable_access_suite=True, **USERS)

    assert result["status"] == "partial"
    assert runs(db)["AccessSuite"]["status"] == "failed"
    assert stored(db)["access_suite"]["status"] == "failed"
    assert db.vulnerabilities.docs  # the header findings stayed


@pytest.mark.asyncio
async def test_should_serve_the_warnings_and_the_access_summary_to_the_ui():
    from api.schemas.scans import Scan

    db = database()
    db.scans.docs[0].update(warnings=["Test data was left on the target."], access_suite={"tests_run": 3})

    served = Scan.model_validate(db.scans.docs[0]).model_dump()

    assert served["warnings"] == ["Test data was left on the target."]
    assert served["access_suite"] == {"tests_run": 3}
