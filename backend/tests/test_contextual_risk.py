"""Six-factor contextual risk score + prioritisation route (SIE gap item 6)."""

from __future__ import annotations

import asyncio

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import risk as risk_routes
from services import contextual_risk
from services.contextual_risk import WEIGHTS, cve_of, score_with_context
from tests.api.memdb import MemDB

PUBLIC = {"exposure": "internet_facing", "data_sensitivity": "regulated", "asset_criticality": "critical"}
INTERNAL = {"exposure": "isolated", "data_sensitivity": "public", "asset_criticality": "low"}


def test_weights_should_sum_to_one():
    assert sum(WEIGHTS.values()) == pytest.approx(1.0)


def test_should_score_same_finding_higher_on_exposed_sensitive_critical_asset():
    finding = {"severity": "high", "reachable": True}
    hi, _ = score_with_context(finding, PUBLIC, epss=None, kev=False)
    lo, _ = score_with_context(finding, INTERNAL, epss=None, kev=False)
    assert hi > lo
    assert hi == round(0.25 * 75 + 0.20 * 70 + 0.15 * 100 + 0.15 * 100 + 0.15 * 100 + 0.10 * 60)


def test_should_floor_known_exploited_vulnerability_at_ninety():
    score, factors = score_with_context({"severity": "low", "cve_id": "CVE-2021-44228"}, INTERNAL, epss=0.1, kev=True)
    assert score == 90
    assert factors["overrides"] == ["cisa_kev_floor"]
    assert factors["sources"]["kev"] is True and factors["sources"]["epss"] == 0.1


def test_should_raise_exposure_for_dast_findings_and_confidence_for_verified_ones():
    _, base = score_with_context({"severity": "medium"}, INTERNAL, epss=None, kev=False)
    _, dast = score_with_context(
        {"severity": "medium", "url": "https://x", "runtime_verified": True}, INTERNAL, epss=None, kev=False
    )
    assert dast["factors"]["exposure"] == 70 > base["factors"]["exposure"]
    assert dast["factors"]["evidence_confidence"] == 100


@pytest.mark.parametrize(("raw", "expected"), [("cve-2023-1234", "CVE-2023-1234"), ("N/A", None), (None, None)])
def test_should_only_accept_well_formed_cve_ids(raw, expected):
    assert cve_of({"cve_id": raw}) == expected


def test_should_return_empty_kev_catalog_when_feed_is_down():
    class _Down:
        async def get(self, _url):
            raise RuntimeError("network down")

    assert asyncio.run(contextual_risk.load_kev_catalog(None, client=_Down())) == frozenset()


@pytest.fixture
def risk_client(monkeypatch):
    db = MemDB()
    db.repositories.docs.append({"id": "repo-1"})
    db.scans.docs.append({"id": "scan-1", "repo_id": "repo-1", "status": "completed"})
    db.vulnerabilities.docs.extend(
        [
            {"id": "low-kev", "scan_id": "scan-1", "severity": "low", "cve_id": "CVE-2021-44228"},
            {"id": "high", "scan_id": "scan-1", "severity": "high"},
            {"id": "review", "scan_id": "scan-1", "severity": "critical", "triage_tier": "needs_review"},
        ]
    )

    async def _kev(_db=None, client=None):
        return frozenset({"CVE-2021-44228"})

    async def _epss(cve, db=None, client=None):
        return 0.97

    monkeypatch.setattr(contextual_risk, "load_kev_catalog", _kev)
    monkeypatch.setattr(contextual_risk, "_epss_for_cve", _epss)
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(risk_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    return TestClient(app), db


def test_should_persist_scores_and_rank_kev_first(risk_client):
    client, db = risk_client
    assert client.put("/api/repositories/repo-1/risk-context", json=PUBLIC).status_code == 200
    assert client.put("/api/repositories/repo-1/risk-context", json={"exposure": "moon"}).status_code == 422
    body = client.post("/api/scans/detail/scan-1/prioritize").json()
    assert [f["id"] for f in body["data"]] == ["low-kev", "high"]  # needs_review tier excluded
    assert body["kev_count"] == 1
    stored = {d["id"]: d for d in db.vulnerabilities.docs}
    assert stored["low-kev"]["kev"] is True and stored["low-kev"]["risk_score"] >= 90
    assert "risk_score" not in stored["review"]


def test_should_404_prioritize_for_unknown_scan(risk_client):
    client, _ = risk_client
    assert client.post("/api/scans/detail/nope/prioritize").status_code == 404
