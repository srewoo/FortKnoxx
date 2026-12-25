"""Go dataflow verifier: paired fixtures, fail-open cases, registry, gate."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from engines.triage import dataflow_gate
from engines.triage.dataflow import registry, verify_file
from engines.triage.dataflow.go_verifier import verify_go
from tests.dataflow_go_cases import CASES, HEADS, PRELUDE

# Safe fixtures the verifier deliberately leaves ``unknown``.
EXPECTED_UNKNOWN = {
    "path_open": 'os.Open also opens directories, and filepath.Base("..") is ".."',
    "path_env_args": "os.TempDir() is an unmodelled call result",
    "path_gin_file": 'c.File serves directories, and filepath.Base("..") is ".."',
}
# Vulnerable fixtures that are kept as ``unknown`` rather than ``confirmed``.
UNCONFIRMED = {
    "sql_allowlist",
    "sql_map_lookup",
    "sql_uuid",
    "ssrf_escaped_query",
}
IDS = [c[0] for c in CASES]


def build(body: str, framework: str = "http", extra: str = "") -> str:
    tail = "\n    return nil" if framework == "echo" and "return" not in body else ""
    inner = textwrap.indent(body, "    ")
    return f"{PRELUDE}\n{extra}\n{HEADS[framework]}\n{inner}{tail}\n}}\n"


def run(source: str, family: str, tag: str = "// SINK") -> str:
    lines = source.split("\n")
    line = next(i + 1 for i, text in enumerate(lines) if tag in text)
    return verify_go(source.encode(), line, family).status


@pytest.mark.parametrize(("name", "family", "fw", "vuln", "safe"), CASES, ids=IDS)
def test_should_never_refute_vulnerable_variant(name, family, fw, vuln, safe) -> None:
    status = run(build(vuln, fw), family)
    assert status in {"confirmed", "unknown"}
    if name not in UNCONFIRMED:
        assert status == "confirmed"


@pytest.mark.parametrize(("name", "family", "fw", "vuln", "safe"), CASES, ids=IDS)
def test_should_refute_safe_variant_when_inputs_are_clean(name, family, fw, vuln, safe) -> None:
    expected = "unknown" if name in EXPECTED_UNKNOWN else "refuted"
    assert run(build(safe, fw), family) == expected


SQL, CMD, PATH, XSS = "injection.sql", "injection.command", "path_traversal", "xss"

FAIL_OPEN = {
    "unknown_call": ("q := buildQuery(r)\ndb.Query(q) // SINK", SQL),
    "unknown_param_interface": ("var s Store\ndb.Query(s.Name()) // SINK", SQL),
    "package_var": ("db.Query(tableName) // SINK", SQL),
    "channel": ("ch := make(chan string)\nq := <-ch\ndb.Query(q) // SINK", SQL),
    "goroutine_write": ('q := "a"\ngo func() { q = r.FormValue("q") }()\ndb.Query(q) // SINK', SQL),
    "reflect": ('q := "a"\nreflect.ValueOf(&q).Elem().SetString("b")\ndb.Query(q) // SINK', SQL),
    "recover": ('defer func() { recover() }()\ndb.Query("a") // SINK', SQL),
    "goto": ('q := "a"\ngoto done\ndone:\ndb.Query(q) // SINK', SQL),
    "pointer_write": ('q := "a"\np := &q\nfill(p)\ndb.Query(q) // SINK', SQL),
    "env": ('db.Query("SELECT " + os.Getenv("T")) // SINK', SQL),
    "struct_from_call": ("s := load()\ndb.Query(s.Query) // SINK", SQL),
    "tainted_argv_flag": ('exec.Command("git", "clone", r.FormValue("u")).Run() // SINK', CMD),
    "unknown_program": ('exec.Command(pick(), r.FormValue("u")).Run() // SINK', CMD),
    "bare_shell": ('cmd := exec.Command("sh") // SINK\ncmd.Run()', CMD),
    "args_added_later": (
        'cmd := exec.Command("sh", "-c") // SINK\ncmd.Args = append(cmd.Args, r.FormValue("c"))\ncmd.Run()',
        CMD,
    ),
    "stdin_pipe": (
        'cmd := exec.Command("sh", "-e") // SINK\nin, _ := cmd.StdinPipe()\nio.WriteString(in, r.FormValue("c"))',
        CMD,
    ),
    "url_rewritten": (
        'req, _ := http.NewRequest("GET", "http://a.local/", nil) // SINK\nreq.URL.Host = r.FormValue("h")',
        "ssrf",
    ),
    "prefix_guard": (
        'p := filepath.Clean(r.FormValue("p"))\nif !strings.HasPrefix(p, base) {\n    return\n}\nos.Open(p) // SINK',
        PATH,
    ),
    "base_then_more": ('os.Open(filepath.Join(filepath.Base(r.FormValue("p")), "x")) // SINK', PATH),
    "base_remove_all": ('os.RemoveAll(filepath.Join(base, filepath.Base(r.FormValue("p")))) // SINK', PATH),
    "attribute_context": (
        'fmt.Fprintf(w, "<a href=\'%s\'>x</a>", html.EscapeString(r.FormValue("u"))) // SINK',
        XSS,
    ),
    "unescaped_again": (
        's := html.EscapeString(r.FormValue("u"))\nw.Write([]byte(html.UnescapeString(s))) // SINK',
        XSS,
    ),
    "method_value": ('run := db.Query\nrun(r.FormValue("q")); db.Query("a") // SINK', SQL),
    "no_sink_on_line": ('x := r.FormValue("q") // SINK\n_ = x', SQL),
    "unreachable_after_return": ('return\ndb.Query("a") // SINK', SQL),
}


@pytest.mark.parametrize(("body", "family"), FAIL_OPEN.values(), ids=FAIL_OPEN.keys())
def test_should_keep_finding_when_not_provably_clean(body: str, family: str) -> None:
    assert run(build(body), family) != "refuted"


def test_should_report_unknown_when_source_does_not_parse() -> None:
    assert verify_go(b"package x\nfunc (", 2, SQL).status == "unknown"


def test_should_report_unsupported_family() -> None:
    assert verify_go(b"package x\n", 1, "crypto.weak_hash").status == "unsupported"


def test_should_report_unknown_for_package_level_code() -> None:
    assert verify_go(b'package x\nvar a = db.Query("q")\n', 2, SQL).status == "unknown"


def test_should_report_unknown_when_file_is_too_large() -> None:
    assert verify_go(b"package x\n" + b" " * (600 * 1024), 1, SQL).status == "unknown"


def _write(tmp_path: Path, body: str) -> tuple[Path, int]:
    source = build(body)
    target = tmp_path / "h.go"
    target.write_text(source)
    line = next(i + 1 for i, text in enumerate(source.split("\n")) if "// SINK" in text)
    return target, line


def test_should_register_go_adapter_for_go_files() -> None:
    adapter = registry.adapter_for("a/b.go")
    assert adapter is not None
    assert (adapter.language, adapter.engine_id) == ("go", "fortknoxx-dataflow-go/1")


def test_should_disable_go_when_kill_switch_set(monkeypatch, tmp_path: Path) -> None:
    target, line = _write(tmp_path, 'db.Query("a") // SINK')
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY_GO", "0")
    assert registry.adapter_for(target) is None
    assert verify_file(target, line, SQL).status == "unsupported"


@pytest.mark.parametrize(
    ("body", "kept", "suppressed"),
    [
        ('db.Query("SELECT 1") // SINK', 0, 1),
        ('db.Query(r.FormValue("q")) // SINK', 1, 0),
    ],
)
def test_should_suppress_only_refuted_findings_in_gate(tmp_path, body, kept, suppressed) -> None:
    target, line = _write(tmp_path, body)
    finding = {"file_path": target.name, "line_start": line, "cwe": "CWE-89"}
    out_kept, out_suppressed, _ = dataflow_gate.apply_dataflow_verification([finding], str(tmp_path))
    assert (len(out_kept), len(out_suppressed)) == (kept, suppressed)
    assert finding["dataflow"]["engine"] == "fortknoxx-dataflow-go/1"
