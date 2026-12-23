"""The in-app help must describe the scanners, defaults and score the backend really has."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engines.feature_tiers import FEATURES, Tier
from services.scan_pipeline.collect import ALL_SCANNERS
from services.scan_pipeline.llm_review import max_findings
from services.scan_profiles import load_profiles
from services.scoring import security_score_for
from settings.models import ScannerSettings

PAGE = Path(__file__).resolve().parents[2] / "frontend" / "src" / "pages" / "Help"
# The backend image contains only the backend.
pytestmark = pytest.mark.skipif(not PAGE.is_dir(), reason="frontend sources are not here")


@pytest.fixture(scope="module")
def facts():
    return json.loads((PAGE / "helpFacts.json").read_text())


def test_lists_exactly_the_scanners_a_user_can_run(facts):
    flags = [s["flag"] for s in facts["scanners"]]
    assert len(flags) == len(set(flags))
    # ZAP against a live app has its own endpoint instead of running with a scan.
    assert set(flags) == {spec.flag for spec in ALL_SCANNERS if spec.flag} | {"enable_zap_dast"}


def test_defaults_and_support_level(facts):
    settings = ScannerSettings()
    for scanner in facts["scanners"]:
        flag = scanner["flag"]
        assert scanner["on"] == getattr(settings, flag), flag
        assert scanner.get("experimental", False) == (FEATURES[flag].tier is Tier.EXPERIMENTAL), flag


def test_score_and_llm_limit(facts, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_TRIAGE_MAX_FINDINGS", raising=False)
    assert facts["scoreWeights"] == {
        s: 100 - security_score_for([{"severity": s}]) for s in facts["scoreWeights"]
    }
    assert facts["maxFindingsSentToLlm"] == max_findings()


def test_profiles_are_the_ones_described():
    page = (PAGE / "SetupSections.jsx").read_text()
    for name, profile in load_profiles().items():
        gate = " and ".join(profile.gate.fail_on_severities).capitalize()
        assert f'["{name}", ' in page and gate in page
        assert profile.gate.require_complete_scan and profile.gate.fail_on_kev
