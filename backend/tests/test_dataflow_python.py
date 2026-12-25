"""Python dataflow verifier: paired fixtures, fail-open cases, registry, gate."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from engines.triage import dataflow_gate
from engines.triage.dataflow import registry, verify_file
from engines.triage.dataflow.python_verifier import verify_python
from tests.dataflow_python_cases import CASES, PRELUDE

# Safe fixtures the verifier deliberately leaves ``unknown`` (name -> reason).
EXPECTED_UNKNOWN: dict[str, str] = {
    "path_open_vs_basename": "basename('..') is '..', so it is not proven harmless",
}


def build(body: str, *, route: bool = True, params: str = "") -> str:
    head = "@app.route('/h')\ndef h():\n" if route else f"def h({params}):\n"
    return PRELUDE + head + textwrap.indent(body, "    ") + "\n"


def run(src: str, family: str, tag: str = "# SINK") -> str:
    lines = src.split("\n")
    line = next(i + 1 for i, text in enumerate(lines) if tag in text)
    return verify_python(src.encode(), line, family).status


@pytest.mark.parametrize(("name", "family", "vuln", "safe"), CASES, ids=[c[0] for c in CASES])
def test_should_never_refute_vulnerable_variant(name: str, family: str, vuln: str, safe: str) -> None:
    assert run(build(vuln), family) in {"confirmed", "unknown"}


@pytest.mark.parametrize(("name", "family", "vuln", "safe"), CASES, ids=[c[0] for c in CASES])
def test_should_refute_safe_variant_when_inputs_are_clean(
    name: str, family: str, vuln: str, safe: str
) -> None:
    expected = "unknown" if name in EXPECTED_UNKNOWN else "refuted"
    assert run(build(safe), family) == expected


@pytest.mark.parametrize(("name", "family", "vuln", "safe"), CASES, ids=[c[0] for c in CASES])
def test_should_confirm_vulnerable_variant_with_modelled_source(
    name: str, family: str, vuln: str, safe: str
) -> None:
    assert run(build(vuln), family) == "confirmed"


FAIL_OPEN = {
    "kwargs_flow": ("cmd = build(**request.args)\nos.system(cmd)  # SINK", "injection.command"),
    "eval_elsewhere": ("exec(request.args['c'])\nos.system('ls')  # SINK", "injection.command"),
    "dynamic_getattr": ("getattr(os, request.args['m'])('ls')  # SINK", "injection.command"),
    "unknown_helper": ("cmd = make_cmd('ls')\nos.system(cmd)  # SINK", "injection.command"),
    "comprehension": ("cs = [c for c in request.args]\nos.system(cs[0])  # SINK", "injection.command"),
    "lambda": ("f = lambda: request.args['c']\nos.system(f())  # SINK", "injection.command"),
    "star_args": ("os.system(*request.args.getlist('c'))  # SINK", "injection.command"),
    "global_name": ("global CMD\nos.system(CMD)  # SINK", "injection.command"),
    "class_attr": ("os.system(self.cmd)  # SINK", "injection.command"),
    "list_passed_to_helper": ("p = ['ls']\nmutate(p)\nos.system(p[0])  # SINK", "injection.command"),
    "env_var": ("os.system(os.environ['CMD'])  # SINK", "injection.command"),
    "loop_carried": (
        "x = 'ls'\nfor _ in range(2):\n    os.system(x)  # SINK\n    x = request.args['c']",
        "injection.command",
    ),
    "no_sink_on_line": ("y = 1  # SINK", "injection.command"),
}


@pytest.mark.parametrize("name", sorted(FAIL_OPEN))
def test_should_not_refute_when_flow_is_not_modelled(name: str) -> None:
    body, family = FAIL_OPEN[name]
    assert run(build(body), family) in {"unknown", "confirmed"}


def test_should_keep_argv_form_with_tainted_argument_as_unknown_not_refuted() -> None:
    # CWE-88: no shell, but a tainted element is still argument injection.
    body = 'b = request.args["b"]\nsubprocess.run(["git", "clone", b])  # SINK'
    assert run(build(body), "injection.command") == "unknown"
    assert run(build('subprocess.run([request.args["c"], "-l"])  # SINK'), "injection.command") == "confirmed"
    assert (
        run(build('subprocess.run(["ls", shlex.quote(request.args["p"])])  # SINK'), "injection.command")
        == "refuted"
    )


def test_should_keep_unknown_function_parameters_unknown_never_clean() -> None:
    src = build("os.system(cmd)  # SINK", route=False, params="cmd")
    assert run(src, "injection.command") == "unknown"
    sanitised = build("os.system(shlex.quote(cmd))  # SINK", route=False, params="cmd")
    assert run(sanitised, "injection.command") == "unknown"  # sanitizers only act on known-tainted data


def test_should_treat_fastapi_route_parameters_as_tainted() -> None:
    src = PRELUDE + '@router.get("/u")\nasync def u(uid: str):\n    cur.execute(f"SELECT {uid}")  # SINK\n'
    assert run(src, "injection.sql") == "confirmed"


def test_should_treat_django_view_request_as_source() -> None:
    src = PRELUDE + 'def view(request):\n    os.system(request.POST["c"])  # SINK\n'
    assert run(src, "injection.command") == "confirmed"


def test_should_resolve_aliased_imports_to_sinks() -> None:
    src = "import subprocess as sp\nfrom os import system as sh\n@app.get('/x')\ndef h(c):\n    sp.run(c, shell=True)  # SINK\n"
    assert run(src, "injection.command") == "confirmed"
    src = "from os import system as sh\ndef h():\n    sh('ls')  # SINK\n"
    assert run(src, "injection.command") == "refuted"


def test_should_not_treat_shadowed_module_constant_as_clean() -> None:
    src = PRELUDE + "def h(TABLE):\n    cur.execute('select * from ' + TABLE)  # SINK\n"
    assert run(src, "injection.sql") == "unknown"


def test_should_not_let_module_constant_shadow_enclosing_function_local() -> None:
    src = (
        PRELUDE + "CMD = 'ls'\ndef outer():\n    CMD = input()\n    def inner():\n"
        "        os.system(CMD)  # SINK\n    return inner\n"
    )
    assert run(src, "injection.command") == "unknown"


def test_should_return_unknown_on_syntax_errors_and_unsupported_family() -> None:
    assert verify_python(b"def (:\n", 1, "injection.sql").status == "unknown"
    assert verify_python(b"x = 1\n", 1, "crypto.weak_hash").status == "unsupported"


# ---------------------------------------------------------------- registry
def test_should_dispatch_by_suffix_and_leave_java_to_the_java_verifier(tmp_path: Path) -> None:
    assert registry.adapter_for("A.java").language == "java"
    assert registry.adapter_for("a.py").language == "python"
    assert registry.adapter_for("a.rb") is None
    f = tmp_path / "x.rb"
    f.write_text("puts 1")
    assert verify_file(f, 1, "injection.sql").status == "unsupported"
    j = tmp_path / "A.java"
    j.write_text(
        "class A { void m(javax.servlet.http.HttpServletRequest r, java.sql.Statement s) throws Exception {\n"
        's.executeQuery(r.getParameter("q")); } }\n'
    )
    assert verify_file(j, 2, "injection.sql").status == "confirmed"


def test_should_honour_global_and_per_language_kill_switches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY_PYTHON", "0")
    assert registry.adapter_for("a.py") is None
    assert registry.adapter_for("A.java") is not None
    monkeypatch.delenv("FORTKNOXX_DATAFLOW_VERIFY_PYTHON")
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY_JAVA", "0")
    assert registry.adapter_for("A.java") is None
    assert registry.adapter_for("a.py") is not None
    monkeypatch.delenv("FORTKNOXX_DATAFLOW_VERIFY_JAVA")
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    assert registry.adapter_for("a.py") is None and registry.adapter_for("A.java") is None


# -------------------------------------------------------------------- gate
def _finding(path: str, line: int, cwe: str) -> dict:
    return {"file_path": path, "line_start": line, "cwe": cwe, "confidence": "medium"}


def test_should_suppress_refuted_python_finding_and_tag_engine(tmp_path: Path) -> None:
    (tmp_path / "safe.py").write_text("import os\ndef h():\n    os.system('ls')\n")
    (tmp_path / "vuln.py").write_text(
        "import os\nfrom flask import request\ndef h():\n    os.system(request.args['c'])\n"
    )
    findings = [
        _finding("safe.py", 3, "CWE-78"),
        _finding("vuln.py", 4, "CWE-78"),
        _finding("notes.md", 1, "CWE-78"),
    ]
    kept, suppressed, counts = dataflow_gate.apply_dataflow_verification(findings, str(tmp_path))
    assert [f["file_path"] for f in suppressed] == ["safe.py"]
    assert suppressed[0]["dataflow"]["engine"] == "fortknoxx-dataflow-python/1"
    vuln = next(f for f in kept if f["file_path"] == "vuln.py")
    assert vuln["confidence"] == "high" and vuln["dataflow"]["status"] == "confirmed"
    assert counts == {"refuted": 1, "confirmed": 1}


def test_should_keep_python_findings_when_python_switch_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "safe.py").write_text("import os\ndef h():\n    os.system('ls')\n")
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY_PYTHON", "0")
    kept, suppressed, _ = dataflow_gate.apply_dataflow_verification(
        [_finding("safe.py", 3, "CWE-78")], str(tmp_path)
    )
    assert len(kept) == 1 and not suppressed and "dataflow" not in kept[0]


# ------------------------------------------------------------ soundness gate
_SECURITY_EVAL = (
    Path(__file__).resolve().parents[2] / "benchmarks/datasets/security_eval/Testcases_Insecure_Code"
)


@pytest.mark.skipif(
    not _SECURITY_EVAL.is_dir(), reason="SecurityEval not fetched (benchmarks/datasets/fetch.sh)"
)
def test_should_not_refute_any_line_of_securityeval_vulnerable_samples() -> None:
    """SecurityEval is positive-only: refuting any line of a sample for its own
    CWE family would risk suppressing a true positive."""
    from engines.triage.cwe_map import canonical_cwe_family
    from engines.triage.dataflow.python_model import VERIFIABLE_FAMILIES

    refuted = []
    for cwe_dir in sorted(_SECURITY_EVAL.iterdir()):
        family = canonical_cwe_family(cwe_dir.name)
        if family not in VERIFIABLE_FAMILIES:
            continue
        for sample in sorted(cwe_dir.glob("*.py")):
            src = sample.read_bytes()
            for line in range(1, src.count(b"\n") + 2):
                if verify_python(src, line, family).status == "refuted":
                    refuted.append(f"{cwe_dir.name}/{sample.name}:{line}")
    assert refuted == []
