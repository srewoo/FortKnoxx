"""Benchmarking the cross-file engine: its traces reach the verifier, and a gap is never scored."""

from __future__ import annotations

import shutil

import pytest
from benchmarks.cve_corpus import engines as corpus
from benchmarks.harness import scan as scan_mod
from benchmarks.harness import scanners as scanners_mod

from tests.cross_file.support import APPS, HERE

from .harness_support import stub

pytestmark = pytest.mark.usefixtures("stand_in_tools")

SINK = "src/main/java/app/UserRepo.java"


@pytest.fixture
def spring(tmp_path):
    return shutil.copytree(APPS / "spring", tmp_path / "spring")


def _engine(tmp_path, monkeypatch, recording: str, code: int = 0) -> None:
    body = f"cat '{HERE / 'recorded' / recording}.json'\nexit {code}"
    monkeypatch.setenv("FORTKNOXX_OPENGREP_BIN", stub(tmp_path / "opengrep", body))


def test_should_keep_the_trace_and_engine_verdict_on_each_prediction(tmp_path, monkeypatch, spring):
    _engine(tmp_path, monkeypatch, "spring_flow")

    result = scanners_mod.SCANNERS["cross_file"](spring)

    assert result.status == "completed", result.reason
    (found,) = result.predictions
    assert found["file"] == str(spring / SINK) and found["line"] == 13
    assert found["cwe"] == "CWE-89" and found["scanner"] == "cross_file"
    assert found["cross_file"] is True and len(found["taint_trace"]) > 1
    assert found["dataflow"]["status"] == "confirmed"


@pytest.mark.parametrize(("recording", "code"), [("out_of_memory", 0), ("bad_rule", 2)])
def test_should_fail_rather_than_score_a_run_with_a_gap(tmp_path, monkeypatch, spring, recording, code):
    _engine(tmp_path, monkeypatch, recording, code)

    result = scanners_mod.SCANNERS["cross_file"](spring)

    assert result.status == "failed" and result.reason and not result.predictions


def test_should_fail_when_the_engine_is_missing(tmp_path, monkeypatch, spring):
    monkeypatch.setenv("FORTKNOXX_OPENGREP_BIN", str(tmp_path / "nowhere"))

    result = scanners_mod.SCANNERS["cross_file"](spring)

    assert result.status == "failed" and "Opengrep" in result.reason


def test_should_say_it_did_not_run_when_there_is_nothing_it_reads(tmp_path):
    (tmp_path / "main.go").write_text("package main\n")

    assert scanners_mod.SCANNERS["cross_file"](tmp_path).status == "not_run"


@pytest.mark.parametrize("asked", [True, False])
def test_should_add_cross_file_to_the_product_row_only_when_asked(tmp_path, monkeypatch, spring, asked):
    _engine(tmp_path, monkeypatch, "spring_flow")
    for name in scan_mod.BASE_ENGINES:
        monkeypatch.setitem(scanners_mod.SCANNERS, name, lambda _t, n=name: scan_mod.not_run(n, "off"))
    monkeypatch.setitem(scanners_mod.SCANNERS, "semgrep", lambda _t: scan_mod.done("semgrep", []))

    outcome = scan_mod.scan(spring, ["fortknoxx", "cross_file"] if asked else ["fortknoxx"])

    product = outcome.engines[0]
    traced = [p for p in product.predictions if p.get("taint_trace")]
    assert product.status == "completed", product.reason
    assert len(traced) == (1 if asked else 0)


def test_should_not_score_a_corpus_entry_when_the_cross_file_run_has_a_gap(tmp_path, monkeypatch, spring):
    _engine(tmp_path, monkeypatch, "out_of_memory")

    run = corpus.run_engine("cross_file", spring, SINK)

    assert run.failure and "memory" in run.failure


def test_should_add_cross_file_to_a_corpus_entry_only_when_asked(tmp_path, monkeypatch, spring):
    _engine(tmp_path, monkeypatch, "spring_flow")
    real = corpus.run_engine
    monkeypatch.setattr(
        corpus, "run_engine",
        lambda name, *a, **k: real(name, *a, **k) if name == "cross_file" else corpus.Run([]),
    )  # fmt: skip

    off = corpus.scan_tree("java", spring, SINK, tmp_path / "gc")
    on = corpus.scan_tree("java", spring, SINK, tmp_path / "gc", cross_file=True)

    assert not [f for f in off["fortknoxx"].findings if f.get("taint_trace")]
    assert [f["file"] for f in on["fortknoxx"].findings if f.get("taint_trace")] == [SINK]
