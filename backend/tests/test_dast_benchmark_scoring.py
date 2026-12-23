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
        cases = spec["tier_a"] + spec["tier_b"]
        assert len({c["id"] for c in cases}) == len(cases), f"{app}: duplicate case id"
        for case in cases:
            assert case.get("route"), f"{app}/{case['id']}: no route"
            assert case.get("maps_to") or case.get("cwe"), f"{app}/{case['id']}: nothing can match it"
    # The plan's targets are out of 16 and 6; a shorter list would inflate recall.
    assert len(doc["juice_shop"]["tier_b"]) == 16
    assert len(doc["nodegoat"]["tier_b"]) == 6
    assert doc["nodegoat"]["held_out"] and not doc["crapi"].get("held_out")  # crapi: development since 2026-12-23


def _f(method, path, **kw):
    return {"method": method, "file_path": path, "proof_outcome": "confirmed", **kw}


def test_recall_needs_the_right_route_and_weakness():
    score = _load_scorer()
    result = score.score("juice_shop", [
        _f("GET", "/rest/basket/{id}", test_id="FK-BL001", cwe="CWE-639"),
        _f("PUT", "http://app:3000/api/Products/7", test_id="FK-BL005", cwe="CWE-639"),
        _f("GET", "/rest/basket/3", cwe="CWE-79", title="unrelated"),
    ])
    # The BL005 on /Products does not also credit basket-item-tamper or forged-review.
    assert result["tier_b"]["hit"] == ["basket-access", "product-tamper"]
    assert result["tier_b"]["score"] == "2/16"


def test_needs_review_findings_do_not_count():
    score = _load_scorer()
    lead = _f("GET", "/rest/basket/{id}", test_id="FK-BL001", cwe="CWE-639", triage_tier="needs_review")
    likely = {**_f("GET", "/rest/basket/{id}", test_id="FK-BL001"), "proof_outcome": "likely"}
    result = score.score("juice_shop", [lead, likely])
    assert result["tier_b"]["score"] == "0/16" and result["main_list"]["findings"] == 0


def test_precision_counts_unvouched_findings_against_the_run_and_collapses_duplicates():
    score = _load_scorer()
    real = _f("GET", "/rest/basket/{id}", test_id="FK-BL001", cwe="CWE-639")
    result = score.score("juice_shop", [
        real, dict(real),
        {"file_path": "http://app:3000", "cwe": "CWE-693", "title": "Missing CSP"},
        {"file_path": "/nowhere", "cwe": "CWE-89", "title": "bogus"},
    ])
    assert result["main_list"] == {"findings": 4, "distinct": 3, "true": 1, "hardening": 1, "unmatched": 1}
    assert result["precision_strict"] == 0.333 and result["precision_with_hardening"] == 0.667


def test_scorer_rejects_unknown_app():
    score = _load_scorer()
    with pytest.raises(SystemExit):
        score.load_truth("nope")


def test_a_finding_located_in_source_is_scored_on_the_route_it_names():
    score = _load_scorer()
    live = _f("GET", "/rest/basket/{id}", test_id="FK-BL001", cwe="CWE-639")
    in_code = {"file_path": "server.ts", "url": "/rest/basket/{id}", "method": "GET", "cwe": "CWE-639",
               "test_id": "FKX-POL-001", "proof_outcome": "confirmed"}
    result = score.score("juice_shop", [live, in_code])
    assert result["main_list"] == {"findings": 2, "distinct": 1, "true": 1, "hardening": 0, "unmatched": 0}


def test_a_route_that_takes_every_method_matches_the_case_but_another_method_does_not():
    score = _load_scorer()
    any_method = {"file_path": "views.py", "url": "/workshop/api/shop/orders/{order_id}", "method": "ANY",
                  "cwe": "CWE-306", "test_id": "FKX-POL-002", "proof_outcome": "confirmed"}
    assert score.score("crapi", [any_method])["main_list"]["true"] == 1
    assert score.score("crapi", [{**any_method, "method": "DELETE"}])["main_list"]["unmatched"] == 1
