"""What ZAP may request from an API description: it sends every operation in it, writes included."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from scanners import zap_dast_scanner
from scanners.zap.runtime import ZapExit
from services import live_policy
from services.dast_orchestrator import run_dast_scan
from tests.api.live_target_support import PUBLIC, closed_wire, prove, register  # noqa: F401
from tests.api.tenancy_support import tenancy_db  # noqa: F401 - fixtures

pytestmark = pytest.mark.asyncio
SPEC = f"{PUBLIC}/openapi.json"
spiders: list[dict] = []


def _app() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json={"openapi": "3.0.0", "paths": {}})
        return httpx.Response(200, text="ok")

    return httpx.MockTransport(handler)


@pytest.fixture(name="plans")
def zap_plans(monkeypatch):
    """The real ZAP scanner with Docker and every fetch of its own replaced; records its plans."""
    plans: list[list[str]] = []
    spiders.clear()

    async def yes(*_args, **_kwargs):
        return True

    async def no(*_args, **_kwargs):
        return False

    async def nothing(*_args, **_kwargs):
        return None

    async def discovered(*_args, **_kwargs):
        return SPEC

    async def run(self, _broker, workdir, _config):
        import yaml

        plan = yaml.safe_load((workdir / "plan.yaml").read_text())
        plans.append([job["type"] for job in plan["jobs"]])
        spiders.extend(j["parameters"] for j in plan["jobs"] if j["type"] == "spider")
        (workdir / "zap-report.json").write_text('{"site": []}')
        return ZapExit(0)

    monkeypatch.setattr(zap_dast_scanner, "broker_from_env", lambda: None)
    monkeypatch.setattr(zap_dast_scanner, "_docker_available", yes)
    monkeypatch.setattr(zap_dast_scanner, "_ensure_image", nothing)
    monkeypatch.setattr(zap_dast_scanner, "_looks_like_spa", no)
    monkeypatch.setattr(zap_dast_scanner, "discover_openapi_spec_url", discovered)
    monkeypatch.setattr(zap_dast_scanner, "fetch_retargeted", nothing)
    monkeypatch.setattr(zap_dast_scanner.ZAPDastScanner, "_run", run)
    return plans


async def _scan(db, monkeypatch, tmp_path, **options):
    monkeypatch.setenv("FORTKNOXX_ZAP_WORKDIR", str(tmp_path))
    db.scans.docs.append({"id": "s-z", "repo_id": "repo-1", "status": "queued"})
    async with httpx.AsyncClient(transport=_app()) as client:
        return await run_dast_scan(db, scan_id="s-z", repo_id="repo-1", target_url=PUBLIC, http_client=client,
                                   enable_zap=True, openapi_url=SPEC, **options)  # fmt: skip


@pytest.mark.parametrize("profile", ["active", "safe"])
async def test_should_import_nothing_on_production_without_the_write_step(db, wire, plans, monkeypatch,
                                                                         tmp_path, profile):  # fmt: skip
    register(db, target_environment="production")
    prove(db)

    await _scan(db, monkeypatch, tmp_path, profile=profile, production_steps=["dast_active"])

    assert plans and "openapi" not in plans[0], plans
    assert ("activeScan" in plans[0]) is (profile == "active")


@pytest.mark.parametrize("profile", ["passive", "safe"])
async def test_should_import_nothing_from_a_public_host_without_proof(db, wire, plans, monkeypatch,
                                                                     tmp_path, profile):  # fmt: skip
    register(db)

    await _scan(db, monkeypatch, tmp_path, profile=profile)

    assert plans and "openapi" not in plans[0], plans


@pytest.mark.parametrize(("environment", "steps"), [("staging", []), ("production", ["dast_write"])])
async def test_should_import_the_description_when_writes_are_allowed(db, wire, plans, monkeypatch, tmp_path,
                                                                     environment, steps):  # fmt: skip
    register(db, target_environment=environment)
    prove(db)

    await _scan(db, monkeypatch, tmp_path, profile="safe", production_steps=steps)

    assert "openapi" in plans[0], plans


@pytest.mark.parametrize("dom_xss", [False, True])
@pytest.mark.parametrize(("environment", "steps", "proven"), [("staging", [], False), ("production", [], True),
                                                             ("production", ["dast_active"], True)])  # fmt: skip
@pytest.mark.parametrize("profile", ["passive", "safe"])
async def test_should_not_submit_forms_or_click_where_writes_are_not_allowed(
    db, wire, plans, monkeypatch, tmp_path, profile, environment, steps, proven, dom_xss,
):  # fmt: skip
    register(db, target_environment=environment)
    if proven:
        prove(db)

    await _scan(db, monkeypatch, tmp_path, profile=profile, production_steps=steps, enable_dom_xss=dom_xss)

    assert "spiderAjax" not in plans[0], plans
    assert [spider["postForm"] for spider in spiders] == [False]


async def test_should_crawl_forms_and_scripts_on_a_proven_staging_target(db, wire, plans, monkeypatch,
                                                                        tmp_path):  # fmt: skip
    register(db)
    prove(db)

    await _scan(db, monkeypatch, tmp_path, profile="safe", enable_dom_xss=True)

    assert "spiderAjax" in plans[0] and "postForm" not in spiders[0], (plans, spiders)


async def test_should_tell_the_webhook_about_a_refused_recon(db, wire, monkeypatch):
    register(db, target_environment="production")
    sent: list[tuple] = []

    async def dispatch(_db, event, payload, **_kwargs):
        sent.append((event, payload["scan_id"], payload["status"]))
        return 1

    monkeypatch.setattr(live_policy, "dispatch_webhook_event", dispatch, raising=False)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", None)
    db.scans.docs.append({"id": "s-r", "repo_id": "repo-1", "status": "queued"})

    await run_dast_scan(db, scan_id="s-r", repo_id="repo-1", target_url=PUBLIC, scan_type="recon_nuclei")

    assert sent == [("scan.completed", "s-r", "failed")]
