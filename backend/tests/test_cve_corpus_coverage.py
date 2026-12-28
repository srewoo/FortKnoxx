"""A flawed file that was not fully analysed is a failed run, never a miss."""

from __future__ import annotations

import json
import shutil
import stat
from pathlib import Path

import pytest

# The fixtures module puts the repository root on sys.path, so it is imported first.
# isort: off
from tests.cve_corpus_fixtures import ROOT
from benchmarks.cve_corpus import engines
from utils import scanner_proc
# isort: on

BACKEND = ROOT / "backend"
HAS_SEMGREP = (BACKEND / ".tools" / "semgrep" / "bin" / "pysemgrep").exists()
HAS_BANDIT = (BACKEND / "venv" / "bin" / "bandit").exists()
HAS_GOSEC = shutil.which("go") is not None and (BACKEND / ".tools" / "bin" / "gosec").exists()
RULE = """rules:
- id: yaml-load
  languages: [python]
  severity: ERROR
  message: m
  metadata: {cwe: CWE-502}
  pattern: yaml.load(...)
"""
BAD = "import yaml\nyaml.load(open('x'), Loader=yaml.Loader)\n"


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def _fake_semgrep(tmp_path: Path, monkeypatch, errors: list[dict], scanned: list[str]) -> None:
    """A stand-in that answers like ``semgrep --json --json-output=<file>``."""
    finding = {"path": "other.py", "start": {"line": 1}, "end": {"line": 1}, "check_id": "x"}
    report = json.dumps({"results": [finding], "errors": errors, "paths": {"scanned": scanned}})
    script = tmp_path / "semgrep"
    script.write_text(
        "#!/bin/sh\n"
        f"report='{report}'\n"
        'for a in "$@"; do case "$a" in --json-output=*) echo "$report" > "${a#*=}";;\n'
        """  --sarif-output=*) echo '{"runs": []}' > "${a#*=}";; esac; done\n"""
        'echo "$report"\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("FORTKNOXX_SEMGREP_BIN", str(script))


@pytest.mark.parametrize(
    "kind",
    [
        "Syntax error",
        "Parse error",
        ["PartialParsing", []],
        "OutOfMemory",
        "Too many matches",
        "Stack overflow",
        "Fatal error",
        "Timeout",
    ],
)
def test_should_fail_when_semgrep_reports_any_error_on_the_flawed_file(tmp_path, monkeypatch, kind):
    errors = [{"level": "warn", "type": kind, "path": "app.py", "message": "m"}]
    _fake_semgrep(tmp_path, monkeypatch, errors, ["app.py", "other.py"])

    assert "could not check app.py" in engines.run_engine("semgrep", tmp_path, "app.py").failure
    assert engines.run_engine("semgrep", tmp_path, "other.py").failure is None


def test_should_fail_when_semgrep_did_not_scan_the_flawed_file(tmp_path, monkeypatch):
    _fake_semgrep(tmp_path, monkeypatch, [], ["other.py"])

    assert "did not scan app.py" in engines.run_engine("semgrep", tmp_path, "app.py").failure


@pytest.mark.skipif(not HAS_SEMGREP, reason="needs semgrep")
@pytest.mark.parametrize("flaw", ["vendor/app.py", "ignored/app.py", "big.py"])
def test_real_semgrep_skipping_the_flawed_file_is_a_failed_run(tmp_path, monkeypatch, flaw):
    (tmp_path / "rules.yaml").write_text(RULE)
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")  # no rule downloads from a test
    monkeypatch.setenv("FORTKNOXX_SEMGREP_RULES", str(tmp_path / "rules.yaml"))
    big = BAD + "# padding\n" * 600_000  # over the product's 5 MB limit
    files = {"app.py": BAD, flaw: big if flaw == "big.py" else BAD}
    if flaw == "ignored/app.py":
        files[".semgrepignore"] = "ignored/\n"
    root = _write(tmp_path / "tree", files)

    assert "did not scan" in engines.run_engine("semgrep", root, flaw).failure
    control = engines.run_engine("semgrep", root, "app.py") if flaw != "big.py" else None
    assert control is None or (control.failure is None and control.findings)


@pytest.mark.skipif(not HAS_BANDIT, reason="needs bandit")
def test_real_bandit_skipping_the_flawed_file_is_a_failed_run(tmp_path):
    # The scanned repository's own settings file hides a folder from Bandit.
    ignore = "[bandit]\nexclude: /skipme/\n"
    root = _write(tmp_path, {"app.py": BAD, "skipme/app.py": BAD, ".bandit": ignore})

    assert "did not scan" in engines.run_engine("bandit", root, "skipme/app.py").failure
    assert engines.run_engine("bandit", root, "app.py").failure is None


MD5 = 'package {p}\n\nimport "crypto/md5"\n\nfunc {f}() {{\n\t_ = md5.New()\n}}\n'


@pytest.mark.skipif(not HAS_GOSEC, reason="needs go and gosec")
@pytest.mark.parametrize(
    ("flaw", "head"),
    [
        ("lib/x_windows.go", ""),
        ("lib/tagged.go", "//go:build windows\n\n"),
        ("lib/cgo.go", 'package lib\n\nimport "C"\n'),
        ("lib/x_test.go", ""),
        ("vendor/v/v.go", ""),
        # gosec's default exclusion matches any folder name containing "vendor".
        ("vendors/v.go", ""),
        ("pkg/govendor/v.go", ""),
    ],
)
def test_real_gosec_not_compiling_the_flawed_file_is_a_failed_run(tmp_path, monkeypatch, flaw, head):
    monkeypatch.setenv("CVE_CORPUS_GOPROXY", "off")
    body = MD5.format(p="lib", f="Hidden")
    if head.startswith("package"):
        body = head
    elif head:
        body = head + body
    root = _write(
        tmp_path / "tree",
        {
            "go.mod": "module example.invalid/m\n\ngo 1.21\n",
            "lib/ok.go": MD5.format(p="lib", f="Seen"),
            flaw: body,
        },
    )
    cache = tmp_path / "gocache"

    hidden = engines.run_engine("gosec", root, flaw, go_cache=cache)
    assert "did not compile" in (hidden.failure or ""), hidden
    seen = engines.run_engine("gosec", root, "lib/ok.go", go_cache=cache)
    assert seen.failure is None and seen.findings, seen


@pytest.mark.skipif(not HAS_GOSEC, reason="needs go and gosec")
def test_real_gosec_fails_when_the_flawed_package_does_not_load(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_CORPUS_GOPROXY", "off")
    broken = 'package lib\n\nimport "example.invalid/absent"\n\nfunc F() { absent.G() }\n'
    root = _write(
        tmp_path / "tree",
        {
            "go.mod": "module example.invalid/m\n\ngo 1.21\n",
            "main.go": MD5.format(p="main", f="main"),
            "lib/broken.go": broken,
        },
    )

    run = engines.run_engine("gosec", root, "lib/broken.go", go_cache=tmp_path / "gocache")

    assert "did not load" in (run.failure or ""), run


def test_should_tell_the_sandbox_about_every_folder_semgrep_writes_to(tmp_path, monkeypatch):
    """An undeclared folder is hidden by the sandbox, so the report would be lost on Linux only."""
    _fake_semgrep(tmp_path, monkeypatch, [], ["app.py"])
    launches = []
    real = scanner_proc.run

    def run(cmd, **how):
        launches.append((cmd, how))
        return real(cmd, **how)

    monkeypatch.setattr(scanner_proc, "run", run)
    assert engines.run_engine("semgrep", tmp_path, "app.py").failure is None

    outputs = [str(a).split("=", 1)[1] for a in launches[0][0] if "-output=" in str(a)]
    assert len(outputs) == 2
    assert {str(Path(o).parent) for o in outputs} <= set(launches[0][1]["writable"])
