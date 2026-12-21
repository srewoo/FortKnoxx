"""DAST benchmark ground-truth schema and scorer (PRD Part II task 3.7)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TRUTH = ROOT / "benchmarks" / "dast" / "ground_truth.yaml"


def _load_scorer():
    spec = importlib.util.spec_from_file_location("dast_score", ROOT / "benchmarks" / "dast" / "score.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["dast_score"] = module
    spec.loader.exec_module(module)
    return module


def test_ground_truth_is_well_formed():
    doc = yaml.safe_load(TRUTH.read_text())
    assert set(doc) >= {"juice_shop", "nodegoat", "vampi", "crapi"}
    for app, spec in doc.items():
        assert spec.get("identities"), f"{app}: no identities"
        cases = spec.get("tier_a", []) + spec.get("tier_b", [])
        assert cases, f"{app}: no cases"
        for case in cases:
            assert case.get("id") and case.get("title"), f"{app}: case missing id/title"
            assert isinstance(case.get("maps_to"), list) and case["maps_to"], f"{app}: {case.get('id')} no maps_to"


def test_scorer_counts_only_confirmed_main_list_findings():
    score = _load_scorer()
    findings = [
        {"test_id": "FK-BL001", "method": "GET", "file_path": "/rest/basket/{id}",
         "proof_outcome": "confirmed", "runtime_verified": True},
        {"test_id": "FK-BL005", "method": "PUT", "file_path": "/api/Products/{id}",
         "proof_outcome": "confirmed", "runtime_verified": True},
        {"test_id": "FK-BL012", "proof_outcome": "likely", "triage_tier": "needs_review"},  # not main list
        {"test_id": "FK-MA001", "method": "POST", "file_path": "/api/Feedbacks",
         "proof_outcome": "confirmed", "runtime_verified": True},
    ]
    result = score.score("juice_shop", findings)
    # Route-scoped: basket-access (BL001), product-tamper (BL005 on /Products), feedback (MA001).
    # The BL005 finding does NOT also credit basket-item-tamper or forged-review (different routes).
    assert result["tier_b_recall"] == "3/6"
    assert result["main_list_precision"] == 1.0
    assert result["confirmed_findings"] == 3


def test_scorer_reports_unmatched_expected():
    score = _load_scorer()
    result = score.score("nodegoat", [{"test_id": "FK-BL002", "method": "GET",
                                       "file_path": "/allocations/{userId}", "proof_outcome": "confirmed"}])
    assert result["tier_b_recall"] == "1/2"
    assert "FK-BL010" in result["unmatched_expected"]


def test_scorer_rejects_unknown_app():
    score = _load_scorer()
    with pytest.raises(SystemExit):
        score.load_truth("nope")
