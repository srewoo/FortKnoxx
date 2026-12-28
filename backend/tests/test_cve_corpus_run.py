"""Fetching hostile repositories, failing closed, and one end-to-end run on a local repository."""

from __future__ import annotations

import json
import shutil
import stat
from pathlib import Path

import pytest
import yaml

# The fixtures module puts the repository root on sys.path, so it is imported first.
# isort: off
from tests.cve_corpus_fixtures import FIXED_PY, ROOT, VULNERABLE_PY, commit, entry, origin
from benchmarks.cve_corpus import engines, fetch
from benchmarks.cve_corpus import provenance
from benchmarks.cve_corpus.manifest import load_manifest
from benchmarks.cve_corpus.run import main, tool_versions
from benchmarks.cve_corpus.verify import verify_entry
# isort: on


BACKEND = ROOT / "backend"
HAS_SEMGREP = (BACKEND / ".tools" / "semgrep" / "bin" / "pysemgrep").exists()
HAS_BANDIT = (BACKEND / "venv" / "bin" / "bandit").exists()


def _script(path: Path, body: str) -> str:
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def _pair(tmp_path: Path, extra: dict[str, str] | None = None) -> tuple[Path, str, str]:
    repo = origin(tmp_path / "origin")
    vulnerable = commit(repo, {"app.py": VULNERABLE_PY, **(extra or {})})
    return repo, vulnerable, commit(repo, {"app.py": FIXED_PY})


def _manifest(tmp_path: Path, record: dict) -> Path:
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump({"entries": [record]}))
    return path


def _load(tmp_path: Path, record: dict):
    return load_manifest(_manifest(tmp_path, record), allow_local=True).entries[0]


def test_should_check_out_both_commits_without_following_symlinks(tmp_path):
    repo = origin(tmp_path / "origin")
    (tmp_path / "secret.py").write_text("password = 'x'\n")
    (repo / "link.py").symlink_to(tmp_path / "secret.py")
    vulnerable = commit(repo, {"app.py": VULNERABLE_PY, ".gitattributes": "*.py filter=evil\n"})
    fixed = commit(repo, {"app.py": FIXED_PY})

    trees = fetch.fetch_entry(_load(tmp_path, entry(repo, vulnerable, fixed)), tmp_path / "cache")

    assert (trees.vulnerable / "app.py").read_text() == VULNERABLE_PY
    assert (trees.fixed / "app.py").read_text() == FIXED_PY
    assert not (trees.vulnerable / "link.py").is_symlink()
    assert not (trees.vulnerable / ".git").exists()
    assert trees.hunks == [(5, 1, 5, 1)]


def test_should_fail_loudly_when_a_commit_cannot_be_fetched(tmp_path):
    repo, vulnerable, _ = _pair(tmp_path)
    with pytest.raises(fetch.FetchError):
        fetch.fetch_entry(_load(tmp_path, entry(repo, vulnerable, "c" * 40)), tmp_path / "cache")


def test_should_verify_a_true_entry_and_reject_false_ones(tmp_path):
    repo, vulnerable, fixed = _pair(tmp_path, {"other.py": "x = 1\n"})
    good = _load(tmp_path, entry(repo, vulnerable, fixed))
    assert verify_entry(good, tmp_path / "cache") == []
    untouched = _load(tmp_path, entry(repo, vulnerable, fixed, file="other.py", lines=[[1, 1]]))
    assert any("does not change" in p for p in verify_entry(untouched, tmp_path / "cache"))
    past_end = _load(tmp_path, entry(repo, vulnerable, fixed, lines=[[40, 41]]))
    assert any("has only" in p for p in verify_entry(past_end, tmp_path / "cache"))
    later = commit(repo, {"app.py": "y = 2\n"})
    not_parent = _load(tmp_path, entry(repo, vulnerable, later))
    assert any("parent" in p for p in verify_entry(not_parent, tmp_path / "cache"))


@pytest.mark.parametrize(
    "body",
    [
        "echo boom >&2; exit 2",
        "echo not-json",
        'echo \'{"results": [], "errors": [{"level": "error", "message": "bad config"}]}\'; exit 7',
    ],
)
def test_should_fail_the_run_when_semgrep_breaks(tmp_path, monkeypatch, body):
    monkeypatch.setenv("FORTKNOXX_SEMGREP_BIN", _script(tmp_path / "semgrep", body))
    run = engines.run_engine("semgrep", tmp_path, "app.py")
    assert run.failure and run.failure.startswith("semgrep")


@pytest.mark.parametrize("engine", ["semgrep", "bandit", "gosec"])
def test_should_fail_the_run_when_an_engine_is_missing(tmp_path, monkeypatch, engine):
    monkeypatch.setattr(engines, "find_engine", lambda _name: None)
    assert "not installed" in engines.run_engine(engine, tmp_path, "app.py").failure


def test_should_fail_the_run_when_the_flaw_file_could_not_be_checked(tmp_path, monkeypatch):
    report = {
        "results": [],
        "errors": [{"filename": str(tmp_path / "app.py"), "reason": "syntax error"}],
        "metrics": {str(tmp_path / "other.py"): {}},
    }
    fake = _script(tmp_path / "bandit", f"echo '{json.dumps(report)}'")
    monkeypatch.setattr(engines, "find_engine", lambda _name: fake)
    assert "app.py" in engines.run_engine("bandit", tmp_path, "app.py").failure
    assert engines.run_engine("bandit", tmp_path, "other.py").failure is None


@pytest.mark.skipif(not (HAS_SEMGREP and HAS_BANDIT), reason="needs semgrep and bandit")
def test_end_to_end_with_real_scanners_on_a_local_repository(tmp_path, monkeypatch):
    rule = {
        "rules": [
            {
                "id": "yaml-load",
                "languages": ["python"],
                "severity": "ERROR",
                "message": "m",
                "metadata": {"cwe": "CWE-502"},
                "pattern": "yaml.load(...)",
            }
        ]
    }
    (tmp_path / "rules.yaml").write_text(yaml.safe_dump(rule))
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")  # no rule downloads from a test
    monkeypatch.setenv("FORTKNOXX_SEMGREP_RULES", str(tmp_path / "rules.yaml"))
    repo, vulnerable, fixed = _pair(tmp_path)
    out = tmp_path / "out"

    code = main(
        [
            "--manifest",
            str(_manifest(tmp_path, entry(repo, vulnerable, fixed))),
            "--cache",
            str(tmp_path / "cache"),
            "--output",
            str(out),
            "--allow-local",
        ]
    )

    result = json.loads((out / "results.json").read_text())
    assert code == 0, result
    for scanner in ("fortknoxx", "semgrep"):
        outcome = result["entries"][0]["outcomes"][scanner]
        assert outcome["in_range"] is True and outcome["fixed_in_range"] is False, outcome
    assert result["manifest_revision"] and result["tools"]["semgrep"] and result["tools"]["bandit"]
    assert "| python | fortknoxx | 1/1 |" in (out / "results.md").read_text()


@pytest.mark.usefixtures("stand_in_tools")
def test_should_exit_non_zero_when_any_run_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SEMGREP_BIN", _script(tmp_path / "semgrep", "exit 2"))
    repo, vulnerable, fixed = _pair(tmp_path)
    out = tmp_path / "out"
    code = main(
        [
            "--manifest",
            str(_manifest(tmp_path, entry(repo, vulnerable, fixed))),
            "--cache",
            str(tmp_path / "cache"),
            "--output",
            str(out),
            "--allow-local",
        ]
    )
    result = json.loads((out / "results.json").read_text())
    assert code == 2
    assert result["entries"][0]["outcomes"]["semgrep"]["in_range"] is None
    assert result["summary"]["python/semgrep"]["recall"] is None


@pytest.mark.skipif(
    shutil.which("go") is None or not (BACKEND / ".tools" / "bin" / "gosec").exists(),
    reason="needs go and gosec",
)
def test_real_gosec_finds_a_flaw_in_a_nested_module_without_downloading(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_CORPUS_GOPROXY", "off")
    code = 'package main\n\nimport "crypto/md5"\n\nfunc main() {\n\t_ = md5.New()\n}\n'
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "go.mod").write_text("module example.invalid/svc\n\ngo 1.21\n")
    (tmp_path / "svc" / "main.go").write_text(code)
    run = engines.run_engine("gosec", tmp_path, "svc/main.go", go_cache=tmp_path / "gocache")
    assert run.failure is None, run.failure
    assert any(f["line"] == 6 for f in run.findings), run.findings


def test_should_keep_finished_entries_when_a_run_is_interrupted(tmp_path, monkeypatch):
    repo, vulnerable, fixed = _pair(tmp_path)
    records = [entry(repo, vulnerable, fixed), entry(repo, vulnerable, fixed, id="GHSA-dddd-eeee-ffff")]
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump({"entries": records}))
    scanned = []

    def interrupted(*_args: object) -> dict:
        if len(scanned) == 2:  # both commits of the first entry are done
            raise KeyboardInterrupt
        scanned.append(1)
        return {name: engines.Run([]) for name in ("semgrep", "fortknoxx")}

    monkeypatch.setattr(engines, "scan_tree", interrupted)
    out = tmp_path / "out"
    with pytest.raises(KeyboardInterrupt):
        main(["--manifest", str(path), "--cache", str(tmp_path / "cache"), "--output", str(out),
              "--allow-local", "--jobs", "1"])  # fmt: skip

    result = json.loads((out / "results.json").read_text())
    assert [e["id"] for e in result["entries"]] == ["GHSA-aaaa-bbbb-cccc"]
    assert result["entries_expected"] == 2
    assert "Unfinished run: 1 of 2 entries" in (out / "results.md").read_text()


def test_should_scan_only_the_named_entries_under_the_full_manifest_revision(tmp_path, monkeypatch):
    repo, vulnerable, fixed = _pair(tmp_path)
    records = [entry(repo, vulnerable, fixed), entry(repo, vulnerable, fixed, id="GHSA-dddd-eeee-ffff")]
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump({"entries": records}))
    monkeypatch.setattr(
        engines, "scan_tree", lambda *_a: {n: engines.Run([]) for n in ("semgrep", "fortknoxx")}
    )
    base = ["--manifest", str(path), "--cache", str(tmp_path / "cache"), "--allow-local"]
    out = tmp_path / "out"

    assert main([*base, "--output", str(out), "--only", "GHSA-dddd-eeee-ffff"]) == 0
    result = json.loads((out / "results.json").read_text())
    assert [e["id"] for e in result["entries"]] == ["GHSA-dddd-eeee-ffff"]
    assert result["manifest_revision"] == load_manifest(path, allow_local=True).revision
    assert main([*base, "--output", str(tmp_path / "none"), "--only", "GHSA-zzzz-zzzz-zzzz"]) == 1


@pytest.mark.skipif(
    shutil.which("go") is None or not (BACKEND / ".tools" / "bin" / "gosec").exists(),
    reason="needs go and gosec",
)
def test_should_record_the_release_of_the_installed_gosec():
    assert tool_versions({"go"})["gosec"].startswith("v2.")


def test_should_tie_results_to_the_scanner_code_that_was_measured(tmp_path, monkeypatch):
    rules = tmp_path / "own.yaml"
    rules.write_text("rules: []\n")
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")
    monkeypatch.setenv("FORTKNOXX_SEMGREP_RULES", str(rules))
    monkeypatch.setattr(
        engines, "scan_tree", lambda *_a: {n: engines.Run([]) for n in ("semgrep", "fortknoxx")}
    )
    repo, vulnerable, fixed = _pair(tmp_path)
    base = ["--manifest", str(_manifest(tmp_path, entry(repo, vulnerable, fixed))), "--allow-local",
            "--cache", str(tmp_path / "cache")]  # fmt: skip

    def header(name: str) -> dict:
        assert main([*base, "--output", str(tmp_path / name)]) == 0
        return json.loads((tmp_path / name / "results.json").read_text())

    first = header("a")
    rules.write_text("rules: [] # edited\n")
    second = header("b")

    assert {"git_commit", "git_dirty", "scanner_code"} <= first.keys()
    assert len(first["scanner_code"]) == 64
    assert first["scanner_code"] != second["scanner_code"]


def test_should_tie_results_to_the_code_that_judged_them(tmp_path, monkeypatch):
    scorer = tmp_path / "scorer"
    scorer.mkdir()
    (scorer / "score.py").write_text("SAME = 1\n")
    (scorer / "baseline.json").write_text("{}")
    monkeypatch.setattr(provenance, "SCORER_DIR", scorer)

    first = provenance.code_revision([])
    (scorer / "baseline.json").write_text("[]")  # a saved result is not code
    assert provenance.code_revision([])["scorer_code"] == first["scorer_code"]
    (scorer / "score.py").write_text("SAME = 2\n")
    second = provenance.code_revision([])

    assert first["scorer_code"] != second["scorer_code"]
    assert first["scanner_code"] == second["scanner_code"]
