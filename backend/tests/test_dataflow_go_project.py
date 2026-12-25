"""Cross-file helper resolution for the Go verifier."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage import dataflow_gate
from engines.triage.dataflow import verify_file
from engines.triage.dataflow.go_project import GoProject

MAIN = """package main

import (
    "fmt"
    "html"
    "net/http"
    "os"

    "example.com/app/util"
)

func h(w http.ResponseWriter, r *http.Request) {
    BODY // SINK
    _, _, _, _ = fmt.Sprint, html.EscapeString, os.Open, util.Clean
}
"""

HELPERS = """package main

const table = "users"

var columns = map[string]string{"n": "name"}

var mutated = map[string]string{"n": "name"}

var Exported = "a"

func pick(s string) string { return columns[s] }

func echo(s string) string { return s }

func fixed(s string) (string, error) { return "a", nil }

func looped(s string) string { return looped(s) }

func first(s string) string { return second(s) }

func second(s string) string { return third(s) }

func third(s string) string { return fourth(s) }

func fourth(s string) string { return "a" }

func deferred(s string) (out string) {
    defer func() { out = s }()
    return "a"
}

func poke(p []string, s string) { p[0] = s }

func remember(r *http.Request) { mutated["n"] = r.FormValue("x") }

func dup(s string) string { return "a" }
"""

DUPLICATE = """//go:build other

package main

func dup(s string) string { return s }
"""

UTIL = """package util

import "path/filepath"

func Clean(p string) string { return filepath.Base(p) }

func Same(p string) string { return p }

func Link(s string) string { return "<a href='" + s + "'>x</a>" }

func hidden(p string) string { return "a" }
"""

Q = 'r.FormValue("q")'
SQL, PATH, XSS = "injection.sql", "path_traversal", "xss"


def project(tmp_path: Path, body: str) -> tuple[Path, int]:
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    (tmp_path / "util").mkdir()
    (tmp_path / "util" / "util.go").write_text(UTIL)
    (tmp_path / "helpers.go").write_text(HELPERS)
    (tmp_path / "other.go").write_text(DUPLICATE)
    source = MAIN.replace("BODY", body)
    (tmp_path / "main.go").write_text(source)
    line = next(i + 1 for i, text in enumerate(source.split("\n")) if "// SINK" in text)
    return tmp_path / "main.go", line


def status(tmp_path: Path, body: str, family: str = SQL) -> str:
    target, line = project(tmp_path, body)
    return verify_file(target, line, family, project=GoProject(tmp_path)).status


SAFE = {
    "const_other_file": ('db.Query("SELECT * FROM " + table)', SQL),
    "constant_map_helper": (f"db.Query(pick({Q}))", SQL),
    "literal_table": (f'db.Query("SELECT " + columns[{Q}])', SQL),
    "helper_returns_constant": (f"a, _ := fixed({Q}); db.Query(a)", SQL),
    "in_module_package": (f"os.ReadFile(util.Clean({Q}))", PATH),
}


@pytest.mark.parametrize(("body", "family"), SAFE.values(), ids=SAFE.keys())
def test_should_refute_when_helper_is_provably_clean(tmp_path, body, family) -> None:
    assert status(tmp_path, body, family) == "refuted"


@pytest.mark.parametrize(
    ("body", "family"),
    [(f"db.Query(echo({Q}))", SQL), (f"os.Open(util.Same({Q}))", PATH)],
    ids=["same_package", "in_module"],
)
def test_should_confirm_when_taint_flows_through_helper(tmp_path, body, family) -> None:
    assert status(tmp_path, body, family) == "confirmed"


KEPT = {
    "recursion": (f"db.Query(looped({Q}))", SQL),
    "too_deep": (f"db.Query(first({Q}))", SQL),
    "defer_rewrites_result": (f"db.Query(deferred({Q}))", SQL),
    "writes_argument": (f's := []string{{"a"}}; poke(s, {Q}); db.Query(s[0])', SQL),
    "mutated_elsewhere": ('db.Query("SELECT " + mutated["n"])', SQL),
    "exported_var": ('db.Query("SELECT " + Exported)', SQL),
    "duplicate_declaration": (f"db.Query(dup({Q}))", SQL),
    "unexported_cross_package": (f"db.Query(util.hidden({Q}))", SQL),
    "escaped_into_href_elsewhere": (f"w.Write([]byte(util.Link(html.EscapeString({Q}))))", XSS),
}


@pytest.mark.parametrize(("body", "family"), KEPT.values(), ids=KEPT.keys())
def test_should_keep_finding_when_helper_is_not_provable(tmp_path, body, family) -> None:
    assert status(tmp_path, body, family) != "refuted"


def test_should_stay_unknown_without_a_project(tmp_path) -> None:
    target, line = project(tmp_path, f"db.Query(pick({Q}))")
    assert verify_file(target, line, SQL).status == "unknown"


def test_should_not_read_outside_the_checkout(tmp_path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "outside.go").write_text('package main\nfunc leak() string { return "a" }\n')
    (repo / "link.go").symlink_to(tmp_path / "outside.go")
    (repo / "main.go").write_text("package main\n\nfunc h() {\n    db.Query(leak())\n}\n")
    assert verify_file(repo / "main.go", 4, SQL, project=GoProject(repo)).status == "unknown"


def test_should_use_the_go_project_in_the_gate(tmp_path) -> None:
    target, line = project(tmp_path, f"db.Query(pick({Q}))")
    finding = {"file_path": target.name, "line_start": line, "cwe": "CWE-89"}
    kept, suppressed, _ = dataflow_gate.apply_dataflow_verification([finding], str(tmp_path))
    assert (len(kept), len(suppressed)) == (0, 1)


def test_should_keep_finding_when_the_flagged_line_runs_a_sink_inside_a_helper(tmp_path) -> None:
    target, line = project(tmp_path, f'run({Q}); db.Query("a")')
    (tmp_path / "run.go").write_text(
        'package main\n\nfunc run(q string) string {\n    db.Query(q)\n    return "a"\n}\n'
    )
    assert verify_file(target, line, SQL, project=GoProject(tmp_path)).status != "refuted"
