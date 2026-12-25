"""The fortknoxx figure is the product pipeline, and it is not scored when part of it broke."""

from __future__ import annotations

from pathlib import Path

import pytest

# The fixtures module puts the repository root on sys.path, so it is imported first.
# isort: off
from tests.cve_corpus_fixtures import commit, entry, git, origin, VULNERABLE_PY, FIXED_PY
from benchmarks.cve_corpus import engines, fetch, gosec_env, run as runner
from benchmarks.cve_corpus.manifest import Entry
# isort: on

SERVLET = """import javax.servlet.http.*;

public class A extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String host = request.getParameter("host");
        Runtime.getRuntime().exec("ping " + host);
    }
}
"""


def _engines(monkeypatch, failing: str = "") -> None:
    def fake(name, *_args, **_kwargs):
        return engines.Run([], f"{name}: broke" if name == failing else None)

    monkeypatch.setattr(engines, "run_engine", fake)


@pytest.mark.parametrize("failing", ["semgrep", "bandit"])
def test_should_not_score_fortknoxx_when_one_of_its_engines_failed(tmp_path, monkeypatch, failing):
    _engines(monkeypatch, failing)

    runs = engines.scan_tree("python", tmp_path, "a.py", tmp_path / "gc")

    assert runs["fortknoxx"].failure == f"{failing}: broke"


def test_should_add_dataflow_findings_to_fortknoxx_but_not_to_semgrep(tmp_path, monkeypatch):
    _engines(monkeypatch)
    (tmp_path / "A.java").write_text(SERVLET)

    runs = engines.scan_tree("java", tmp_path, "A.java", tmp_path / "gc")

    assert [f["file"] for f in runs["fortknoxx"].findings] == ["A.java"]
    assert runs["semgrep"].findings == []


@pytest.mark.parametrize("error", [ValueError, RecursionError])
def test_should_fail_fortknoxx_when_the_dataflow_detector_dies_on_the_flawed_file(
    tmp_path, monkeypatch, error
):
    from engines.triage.dataflow.detector import JavaDetector

    def dies(*_args: object) -> None:
        raise error("detector crashed")

    _engines(monkeypatch)
    monkeypatch.setattr(JavaDetector, "run_method", dies)
    (tmp_path / "A.java").write_text(SERVLET)
    (tmp_path / "B.java").write_text("class B { }\n")

    runs = engines.scan_tree("java", tmp_path, "A.java", tmp_path / "gc")
    assert "dataflow" in (runs["fortknoxx"].failure or "")
    assert runs["semgrep"].failure is None
    assert engines.scan_tree("java", tmp_path, "B.java", tmp_path / "gc")["fortknoxx"].failure is None


@pytest.mark.parametrize(("tree", "padding"), [("out/x", 0), ("x", 30_000)])
def test_should_fail_fortknoxx_when_the_dataflow_detector_never_reads_the_flawed_file(
    tmp_path, monkeypatch, tree, padding
):
    _engines(monkeypatch)
    root = tmp_path / tree
    root.mkdir(parents=True)
    (root / "A.java").write_text(SERVLET + "// padding padding\n" * padding)

    runs = engines.scan_tree("java", root, "A.java", tmp_path / "gc")

    assert "dataflow detector does not read A.java" in (runs["fortknoxx"].failure or "")
    assert runs["semgrep"].failure is None


def test_should_keep_the_go_toolchain_from_compiling_or_cloning(tmp_path):
    env = gosec_env.overrides(tmp_path)

    assert env["CGO_ENABLED"] == "0"  # cgo would hand hostile code to a C compiler
    assert env["GOVCS"] == "*:off"
    assert env["GOTOOLCHAIN"] == "local"
    assert env["GOWORK"] == "off"
    assert env["GOPROXY"].startswith("https://") and "direct" not in env["GOPROXY"]


def test_should_not_run_git_hooks_planted_in_the_cache(tmp_path):
    repo = origin(tmp_path / "origin")
    vulnerable = commit(repo, {"app.py": VULNERABLE_PY})
    record = entry(repo, vulnerable, commit(repo, {"app.py": FIXED_PY}))
    item = Entry.model_validate(record, context={"allow_local": True})
    cache = tmp_path / "cache"
    trees = fetch.fetch_entry(item, cache)
    marker = tmp_path / "hook-ran"
    hook = trees.git_dir / "hooks" / "post-checkout"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    hook.chmod(0o755)
    for done in trees.git_dir.parent.glob("*.complete"):
        done.unlink()

    fetch.fetch_entry(item, cache)

    assert not marker.exists()
    assert git(repo, "rev-parse", "HEAD")


def test_should_record_a_disk_error_as_a_failed_run(tmp_path, monkeypatch):
    def full(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(runner, "fetch_entry", full)
    item = Entry.model_validate(entry(Path("/nowhere"), "a" * 40, "b" * 40), context={"allow_local": True})

    outcomes = runner._scan_entry(item, tmp_path)

    assert all("No space left" in o.failure and o.in_range is None for o in outcomes.values())
