"""ADR-014: every scanner flag is classified, and defaults follow the tier."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.feature_tiers import (
    FEATURES,
    PENDING_CONTRACT,
    Tier,
    experimental_enabled,
    require_experimental,
)
from settings.models import AIScannerSettings, ScannerSettings

BACKEND = Path(__file__).resolve().parents[1]
BENCH_DOC = BACKEND.parent / "docs" / "benchmarks" / "latest.md"
FLAGS = {name: f.default for name, f in ScannerSettings.model_fields.items() if name.startswith("enable_")}


def test_every_scanner_flag_is_classified():
    assert sorted(set(FLAGS) - set(FEATURES)) == []


def test_no_stale_entries():
    stale = [k for k in FEATURES if k.startswith("enable_") and k not in FLAGS]
    assert stale == []


@pytest.mark.parametrize(
    "flag", [k for k, f in FEATURES.items() if f.tier is Tier.EXPERIMENTAL and k in FLAGS]
)
def test_experimental_scanners_default_off(flag):
    assert FLAGS[flag] is False


def test_ai_settings_default_experimental_llm_scanner_off():
    assert AIScannerSettings().enable_llm_security_scanner is False


@pytest.mark.parametrize("key", [k for k, f in FEATURES.items() if f.tier is Tier.CORE])
def test_core_features_cite_evidence_that_exists(key):
    feature = FEATURES[key]
    assert feature.evidence, f"{key} is core but cites no evidence"
    for ev in feature.evidence:
        kind, _, ref = ev.partition(":")
        if kind == "test":
            assert (BACKEND / ref).is_file(), f"{key}: {ref} does not exist"
        elif kind == "benchmark":
            assert f"Benchmark — {ref}" in BENCH_DOC.read_text(), f"{key}: no {ref} results"
        elif kind == "contract":
            assert ref in _contract_cases(), f"{key}: no contract case for {ref}"
        else:
            pytest.fail(f"{key}: unknown evidence kind {kind!r}")


def _contract_cases() -> set[str]:
    from scanner_contracts.cases import by_scanner

    return set(by_scanner())


@pytest.mark.parametrize(
    "key", [k for k, f in FEATURES.items() if any(e.startswith("contract:") for e in f.evidence)]
)
def test_contract_evidence_points_at_a_real_case(key):
    refs = [e.partition(":")[2] for e in FEATURES[key].evidence if e.startswith("contract:")]
    assert set(refs) <= _contract_cases()


def test_default_on_supported_scanners_are_tracked_as_owing_a_contract_test():
    untracked = [
        k
        for k, on in FLAGS.items()
        if on
        and FEATURES[k].tier is Tier.SUPPORTED
        and not FEATURES[k].evidence
        and k not in PENDING_CONTRACT
    ]
    assert untracked == []


def test_pending_contract_only_lists_supported_scanners():
    assert all(FEATURES[k].tier is Tier.SUPPORTED for k in PENDING_CONTRACT)


def test_experimental_switch():
    assert not experimental_enabled("recording_proxy", env={})
    assert experimental_enabled(
        "recording_proxy", env={"FORTKNOXX_EXPERIMENTAL": "oob_server, recording_proxy"}
    )
    assert experimental_enabled("anything", env={"FORTKNOXX_EXPERIMENTAL": "all"})


def test_require_experimental_rejects_non_experimental_names():
    with pytest.raises(ValueError):
        require_experimental("access_suite")
