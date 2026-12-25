"""govulncheck results: only a complete analysis may call a dependency unused."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from engines.triage.reachability import apply_go_reachability
from scanners import go_reachability as gr
from utils import scanner_proc


def _dep(package="x.io/a", ids=("CVE-2026-1111",), path="go.mod"):
    return {
        "package": package,
        "advisory_ids": list(ids),
        "category": "vulnerable-dependency",
        "file_path": path,
    }


def _result(**extra):
    base = {
        "aliases": {"CVE-2026-1111": "GO-2026-1"},
        "known": {("GO-2026-1", "x.io/a")},
        "modules": {"x.io/a"},
    }
    return gr.GoReachability(**{**base, **extra})


@pytest.mark.parametrize(
    ("finding", "result", "reachable"),
    [
        (_dep(), _result(called={("GO-2026-1", "x.io/a")}), True),
        (_dep(), _result(called={("GO-2026-1", "x.io/a")}, complete=False), True),
        (_dep(), _result(), False),
        (_dep(), _result(complete=False), None),
        (_dep(), _result(modules={"x.io/b"}), False),
        (_dep(), _result(modules={"x.io/b"}, complete=False), None),
        (_dep(ids=("CVE-2026-9999",)), _result(), None),  # not in the Go database
        (_dep(package="x.io/a/sub"), _result(called={("GO-2026-1", "x.io/a")}), True),
    ],
)
def test_verdicts(finding, result, reachable):
    apply_go_reachability([finding], result)
    assert finding["reachable"] is reachable
    assert bool(finding.get("review_hint")) == (reachable is False)


def test_other_ecosystems_and_missing_tool_are_left_alone():
    npm = _dep(path="package-lock.json")
    apply_go_reachability([npm], _result())
    assert "reachable" not in npm
    assert apply_go_reachability([_dep()], None) == {"called": 0, "not_called": 0, "unknown": 0}


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "go.mod").write_text("module m\n")
    for name in ("api", "worker"):
        (tmp_path / f"{name}.go").write_text("package main\n\nfunc main() {}\n")
    (tmp_path / "util.go").write_text("package main\n")
    return tmp_path


def _fake(monkeypatch, *, scan_rc=0, ignored=""):
    seen = []

    def run(cmd, extra_env, **_):
        overlay = json.loads(Path(extra_env["GOFLAGS"].split("-overlay=")[1]).read_text())["Replace"]
        out = ignored if gr._IGNORED in cmd else "x.io/a\n"
        if cmd[0] == "govulncheck":
            seen.append(sorted(p.rsplit("/", 1)[1] for p in overlay))
            frame = {"module": "x.io/a", **({"function": "F"} if len(seen) == 1 else {})}
            out = json.dumps({"osv": {"id": "GO-2026-1", "aliases": ["CVE-2026-1111"]}}) + "\n"
            out += json.dumps({"finding": {"osv": "GO-2026-1", "trace": [frame]}})
        return subprocess.CompletedProcess(cmd, scan_rc if cmd[0] == "govulncheck" else 0, out, "boom")

    monkeypatch.setattr(scanner_proc, "run", run)
    monkeypatch.setattr(gr, "is_available", lambda: True)
    return seen


@pytest.mark.asyncio
async def test_each_main_file_is_analysed_on_its_own(repo, monkeypatch):
    seen = _fake(monkeypatch)
    result = await gr.analyse(str(repo))
    assert seen == [["worker.go"], ["api.go"]]
    assert result.complete and result.called == {("GO-2026-1", "x.io/a")}


@pytest.mark.asyncio
async def test_failures_and_hidden_files_make_it_incomplete(repo, monkeypatch):
    _fake(monkeypatch, scan_rc=1)
    result = await gr.analyse(str(repo))
    assert not result.complete and result.error == "boom"
    (repo / "x_linux.go").write_text("package main\n")
    _fake(monkeypatch, ignored=f"{repo}/x_linux.go\n")
    assert not (await gr.analyse(str(repo))).complete
    (repo / "gen.go").write_text("//go:build ignore\n\npackage main\n")
    _fake(monkeypatch, ignored=f"{repo}/gen.go\n{repo}/a_test.go\n")
    assert (await gr.analyse(str(repo))).complete


@pytest.mark.asyncio
async def test_not_a_go_repository(tmp_path, monkeypatch):
    monkeypatch.setattr(gr, "is_available", lambda: True)
    assert await gr.analyse(str(tmp_path)) is None
