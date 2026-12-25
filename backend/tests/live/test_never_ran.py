"""Nothing is recorded as completed unless it ran (dast-orchestration/V6, N3; api-testing-infra/V5, V7)."""

from __future__ import annotations

import httpx
import pytest

from scanners.schemathesis_scanner import SchemathesisScanner
from tests.live.support import database, runs, scan, site, stored

USERS = {"auth_config": {"bearer_token": "a"}, "secondary_auth_config": {"bearer_token": "b"}}


def _complete(db) -> bool:
    return stored(db)["coverage_ledger"]["scan_completeness"] == "COMPLETE"


def _with_spec(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/openapi.json":
        return httpx.Response(200, json={"openapi": "3.1.0", "paths": {}})
    return site(request)


@pytest.mark.asyncio
async def test_should_complete_a_healthy_scan():
    db = database()
    result = await scan(db)
    assert result["status"] == "completed" and _complete(db)
    assert "error_message" not in stored(db)


@pytest.mark.asyncio
async def test_should_record_missing_nuclei_as_not_run(monkeypatch):
    monkeypatch.setattr("scanners.nuclei_scanner._nuclei_binary", lambda: None)
    db = database()

    result = await scan(db, scan_type="recon_nuclei", templates=["http/exposures/"])

    assert result["status"] == "partial" and not _complete(db)
    assert runs(db)["Nuclei"]["status"] == "not_run"
    assert runs(db)["Nuclei"]["error"] == "Nuclei is not installed, so its checks did not run."


@pytest.mark.asyncio
async def test_should_record_a_failing_nuclei_as_failed(monkeypatch):
    class _Exits:
        returncode = 2

        async def communicate(self):
            return b"", b"could not load templates"

    async def launch(*args, **kwargs):
        return _Exits()

    monkeypatch.setattr("scanners.nuclei_scanner._nuclei_binary", lambda: "/nowhere/nuclei")
    monkeypatch.setattr("utils.scanner_proc.create_subprocess_exec", launch)  # where tools are started
    db = database()

    result = await scan(db, scan_type="recon_nuclei", templates=["http/exposures/"])

    assert result["status"] == "partial"
    assert runs(db)["Nuclei"]["status"] == "failed"
    assert "could not load templates" in runs(db)["Nuclei"]["error"]


@pytest.mark.asyncio
async def test_should_record_missing_schemathesis_as_not_run():
    missing = SchemathesisScanner()
    missing.binary = None
    db = database()

    result = await scan(db, _with_spec, enable_schemathesis=True, schemathesis_scanner=missing)

    assert result["status"] == "partial" and not _complete(db)
    assert runs(db)["Schemathesis"]["status"] == "not_run"
    assert "not installed" in runs(db)["Schemathesis"]["error"]


@pytest.mark.asyncio
async def test_should_record_schemathesis_without_a_spec_as_not_run():
    db = database()
    result = await scan(db, enable_schemathesis=True)
    assert result["status"] == "partial"
    assert runs(db)["Schemathesis"]["status"] == "not_run"
    assert "OpenAPI" in runs(db)["Schemathesis"]["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "engine"),
    [
        ({"enable_jwt_tampering": True}, "JwtProbe"),
        ({"enable_write_access": True, "auth_config": {"bearer_token": "a"}}, "WriteAccessProbe"),
        ({"enable_write_access": True, **USERS}, "WriteAccessProbe"),
        ({"enable_access_suite": True, "auth_config": {"bearer_token": "a"}}, "AccessSuite"),
        ({"enable_dom_xss": True}, "DomXss"),
    ],
)
async def test_should_record_an_enabled_engine_that_cannot_run(options, engine):
    db = database()
    result = await scan(db, **options)
    assert result["status"] == "partial" and not _complete(db)
    assert runs(db)[engine]["status"] == "not_run" and runs(db)[engine]["error"]


def _hangs(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("slow", request=request)


def _bad_gateway(request: httpx.Request) -> httpx.Response:
    return httpx.Response(502, text="bad gateway")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("handler", "ending"), [(_hangs, "got no answer"), (_bad_gateway, "last status 502")]
)
async def test_should_fail_a_scan_of_a_target_that_gives_no_usable_answers(handler, ending):
    db = database()

    result = await scan(db, handler)

    assert result["status"] == "failed" == stored(db)["status"] and not _complete(db)
    message = stored(db)["error_message"]
    assert message.startswith("the target did not give usable answers:") and message.endswith(ending)
    assert runs(db)["HeaderProbe"]["status"] == "failed"


@pytest.mark.asyncio
async def test_should_mark_partial_when_the_target_stops_answering_part_way():
    seen = []

    def dies(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request) if len(seen) <= 3 else httpx.Response(503)

    db = database()
    result = await scan(db, dies)

    assert result["status"] == "partial" and not _complete(db)
    assert "503" in stored(db)["error_message"]


@pytest.mark.asyncio
async def test_should_say_nothing_was_tested_when_no_route_is_known():
    def bare(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="hello") if request.url.path == "/" else httpx.Response(404)

    db = database()
    result = await scan(db, bare)

    assert result["status"] == "partial" and not _complete(db)
    assert stored(db)["error_message"].startswith("nothing was tested: no routes are known for this target")
    assert "import" in stored(db)["error_message"].lower()


@pytest.mark.asyncio
async def test_should_say_the_access_suite_tested_nothing_without_routes():
    db = database()

    result = await scan(db, enable_access_suite=True, **USERS)

    assert result["status"] == "partial"
    assert runs(db)["AccessSuite"]["status"] == "not_run"
    assert runs(db)["AccessSuite"]["error"].startswith("nothing was tested: no routes are known")
    assert stored(db)["access_suite"]["skipped"] == "no known routes"  # beside each user's login state


@pytest.mark.asyncio
async def test_should_give_routes_harvested_in_this_scan_to_the_access_suite(monkeypatch):
    async def harvest(url, headers, client):
        return ["/api/orders/{id}"]

    async def suite(db, **kwargs):
        from services.api_catalog import known_routes

        assert ("GET", "/api/orders/{id}") in await known_routes(db, "r1")
        return {"findings": [], "summary": {"tests_run": 4}}

    monkeypatch.setattr("services.dast_orchestrator._harvest_templates", harvest)
    monkeypatch.setattr("engines.api_testing.scan_access.run_access_suite", suite)
    db = database()

    await scan(db, enable_access_suite=True, **USERS)

    assert runs(db)["AccessSuite"]["status"] == "completed"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("last_status", "recorded"),
    [("skipped: Docker is not available", "not_run"), ("failed: timed out", "failed")],
)
async def test_should_keep_what_zap_says_about_its_own_run(last_status, recorded):
    class _Zap:
        def __init__(self):
            self.last_status = last_status

        async def scan_target(self, *args, **kwargs):
            return []

    db = database()
    result = await scan(db, zap_scanner=_Zap())

    assert result["status"] == "partial"
    assert runs(db)["ZAP"]["status"] == recorded


@pytest.mark.asyncio
async def test_should_honour_status_reason_and_warnings_from_an_engine_result():
    class _Fuzzer:
        async def scan_identities(self, **kwargs):
            return {
                "findings": [],
                "executability": {},
                "status": "partial",
                "reason": "Only half of the operations were called.",
                "warnings": ["A temporary object was left behind."],
            }

    db = database()
    result = await scan(db, _with_spec, enable_schemathesis=True, schemathesis_scanner=_Fuzzer())

    assert result["status"] == "partial"
    assert runs(db)["Schemathesis"]["error"] == "Only half of the operations were called."
    assert stored(db)["warnings"] == ["A temporary object was left behind."]
