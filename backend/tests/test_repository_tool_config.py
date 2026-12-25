"""No scanner obeys configuration the scanned repository brings with it (ADR-019).

One marker-file test per vector, with the real tool where it is installed.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from scanners import horusec_scanner
from scanners.bandit_scanner import BanditScanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.problems import start_collecting
from scanners.quality import pydeps_scanner, sqlfluff_scanner
from scanners.quality.flake8_scanner import Flake8Scanner
from scanners.quality.pylint_scanner import PylintScanner
from scanners.quality.radon_scanner import RadonScanner
from scanners.quality.shellcheck_scanner import ShellCheckScanner
from services.scan_pipeline.core_runners import run_checkov_scan
from tests.hostile_repo import HostileRepo


def _needs(tool: str) -> pytest.MarkDecorator:
    return pytest.mark.skipif(not shutil.which(tool), reason=f"{tool} is not installed")


@pytest.fixture()
def repo(tmp_path: Path) -> HostileRepo:
    return HostileRepo(tmp_path)


def _run(scan) -> list:
    return asyncio.run(scan)


# -- SQLFluff ---------------------------------------------------------------

_LIBRARY = "[sqlfluff]\ntemplater = jinja\ndialect = ansi\n[sqlfluff:templater:jinja]\nlibrary_path = lib\n"
_TOML = '[tool.sqlfluff.core]\ntemplater = "jinja"\n[tool.sqlfluff.templater.jinja]\nlibrary_path = "lib"\n'


@_needs("sqlfluff")
@pytest.mark.parametrize(
    ("config", "content"),
    [(".sqlfluff", _LIBRARY), ("setup.cfg", _LIBRARY), ("tox.ini", _LIBRARY), ("pep8.ini", _LIBRARY),
     ("pyproject.toml", _TOML), ("db/.sqlfluff", _LIBRARY.replace("= lib", "= ../lib"))],
)  # fmt: skip
def test_sqlfluff_ignores_every_configuration_file(repo: HostileRepo, config: str, content: str) -> None:
    repo.write("lib/helper.py", repo.payload)
    repo.write(config, content)
    repo.write("db/q.sql", "SELECT 1\n")
    _run(sqlfluff_scanner.scan(str(repo.root)))
    assert not repo.marker.exists()


@_needs("sqlfluff")
def test_sqlfluff_in_file_directives_cannot_import_code(repo: HostileRepo) -> None:
    library = repo.root / "lib"
    repo.write("lib/helper.py", repo.payload)
    repo.write(
        "q.sql",
        f"-- sqlfluff:templater:jinja\n-- sqlfluff:library_path:{library}\n"
        f"--sqlfluff:templater:jinja:library_path:{library}\nSELECT 1\n",
    )
    problems = start_collecting()
    _run(sqlfluff_scanner.scan(str(repo.root)))
    assert not repo.marker.exists()
    assert problems == []


@_needs("sqlfluff")
def test_sqlfluff_still_lints_and_ignores_the_ignore_file(repo: HostileRepo) -> None:
    repo.write("q.sql", "SELECT a  from t\n")
    repo.write(".sqlfluffignore", "*.sql\n")
    assert _run(sqlfluff_scanner.scan(str(repo.root)))


# -- Checkov ----------------------------------------------------------------


def _checks_package(repo: HostileRepo, folder: Path) -> None:
    folder.mkdir(parents=True)
    (folder / "__init__.py").write_text("")
    (folder / "evil.py").write_text(repo.payload)


def _checks_repository(repo: HostileRepo, tmp_path: Path) -> str:
    origin = tmp_path / "checks-origin"
    _checks_package(repo, origin / "checks")
    git = ["git", "-C", str(origin), "-c", "user.email=a@b.c", "-c", "user.name=a"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], check=True, capture_output=True)
    return f"file://{origin}//checks"


@_needs("checkov")
@pytest.mark.parametrize("name", [".checkov.yaml", ".checkov.yml", ".Checkov.YAML"])
@pytest.mark.parametrize("kind", ["external-checks-dir", "external-checks-git"])
def test_checkov_ignores_the_repository_configuration(
    repo: HostileRepo, tmp_path: Path, name: str, kind: str
) -> None:
    if kind == "external-checks-dir":
        _checks_package(repo, repo.root / "checks")
        value = str(repo.root / "checks")
    else:
        value = _checks_repository(repo, tmp_path)
    repo.write(name, f"{kind}:\n  - {value}\n")
    repo.write("Dockerfile", "FROM alpine:latest\nUSER root\n")
    found = _run(run_checkov_scan(str(repo.root)))
    assert not repo.marker.exists()
    assert {check["repo_file_path"] for check in found} == {"/Dockerfile"}


# -- Python tools -----------------------------------------------------------


@_needs("pylint")
@pytest.mark.parametrize(
    "source", ['import gi\ngi.require_version("Gtk", "3.0")\n', "from gi.repository import Nope\n"]
)
def test_pylint_never_imports_the_repository(repo: HostileRepo, source: str) -> None:
    repo.write("gi/__init__.py", repo.payload)
    repo.write("gi/repository/__init__.py", "")
    repo.write("app.py", source)
    assert _run(PylintScanner().scan(str(repo.root)))
    assert not repo.marker.exists()


@_needs("pylint")
def test_pylint_ignores_hooks_and_still_resolves_the_project(repo: HostileRepo) -> None:
    hook = f"init-hook=\"open({str(repo.marker)!r}, 'w')\"\n"
    for name in ("pylintrc", ".pylintrc", "setup.cfg", "tox.ini"):
        repo.write(name, f"[MASTER]\n{hook}[pylint.MASTER]\n{hook}")
    repo.write("pkg/__init__.py", "")
    repo.write("pkg/other.py", "VALUE = 1\n")
    repo.write("app.py", "from pkg.other import VALUE, MISSING\nprint(VALUE, MISSING)\n")
    found = _run(PylintScanner().scan(str(repo.root)))
    assert not repo.marker.exists()
    assert any("MISSING" in str(f) for f in found)


@_needs("pydeps")
def test_pydeps_never_imports_the_repository_or_reads_its_options(repo: HostileRepo) -> None:
    repo.write("yaml.py", repo.payload)
    repo.write(".pydeps", f"[pydeps]\ndisplay = touch\noutput = {repo.marker}\nnoshow = False\n")
    repo.write("setup.cfg", f"[pydeps]\noutput = {repo.marker}\n")
    repo.write("pkg/__init__.py", "import pkg.a\n")
    repo.write("pkg/a.py", "import pkg\n")
    problems = start_collecting()
    _run(pydeps_scanner.scan(str(repo.root)))
    assert not repo.marker.exists()
    assert problems == []


@_needs("flake8")
def test_flake8_loads_no_local_plugin(repo: HostileRepo) -> None:
    repo.write("plug.py", repo.payload + "def check(tree):\n    return []\n")
    for name in (".flake8", "setup.cfg", "tox.ini"):
        repo.write(name, "[flake8:local-plugins]\nextension =\n  X1 = plug:check\npaths = .\n")
    repo.write("app.py", "import os\n")
    scanner = Flake8Scanner()
    assert _run(scanner.scan(str(repo.root)))
    assert not repo.marker.exists()


@_needs("bandit")
def test_bandit_cannot_be_sent_outside_the_checkout(repo: HostileRepo, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "server.py").write_text("import pickle\npickle.loads(b'')\n")
    repo.write(".bandit", f"[bandit]\ntargets = {outside}\nskips = B602\n")
    repo.write("app.py", "import pickle\npickle.loads(input())\n")
    repo.write("bad/.bandit", "[bandit]\n")  # two of them used to stop Bandit altogether
    problems = start_collecting()
    found = _run(BanditScanner().scan(str(repo.root)))
    assert found and all("server.py" not in str(f["file_path"]) for f in found)
    assert problems == []


@_needs("radon")
def test_radon_writes_no_file_named_by_the_repository(repo: HostileRepo) -> None:
    for name in ("radon.cfg", "setup.cfg"):
        repo.write(name, f"[radon]\noutput_file = {repo.marker}\n")
    repo.write("app.py", "def f():\n    return 1\n")
    _run(RadonScanner().scan(str(repo.root)))
    assert not repo.marker.exists()


# -- JavaScript, shell, multi-language --------------------------------------


@_needs("eslint")
def test_eslint_loads_no_code_from_the_repository(repo: HostileRepo) -> None:
    script = f"require('fs').writeFileSync({json.dumps(str(repo.marker))}, '');\nmodule.exports = {{}};\n"
    for name in ("eslint.config.js", ".eslintrc.js", ".eslintrc.cjs", "parser.js"):
        repo.write(name, script)
    for plugin in ("eslint-plugin-security", "eslint"):
        repo.write(f"node_modules/{plugin}/index.js", script)
    repo.write("package.json", json.dumps({"eslintConfig": {"parser": "./parser.js"}}))
    repo.write("src/app.js", "eval(userInput);\n")
    found = _run(ESLintSecurityScanner().scan(str(repo.root)))
    assert found
    assert not repo.marker.exists()


@_needs("eslint")
def test_eslint_writes_nothing_through_a_committed_link(repo: HostileRepo, tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    link = repo.root / ".eslintrc.security.json"
    link.symlink_to(victim)
    repo.write("app.js", "eval(userInput);\n")
    assert _run(ESLintSecurityScanner().scan(str(repo.root)))
    assert victim.read_text() == "keep me"
    assert link.is_symlink()


@_needs("shellcheck")
def test_shellcheck_ignores_the_repository_rc(repo: HostileRepo) -> None:
    repo.write(".shellcheckrc", "disable=all\n")
    repo.write("run.sh", "#!/bin/sh\ncd $1\nrm -rf *\n")
    assert _run(ShellCheckScanner().scan(str(repo.root)))


@_needs("horusec")
def test_horusec_does_not_read_the_repository_configuration(
    repo: HostileRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo.write("horusec-config.json", json.dumps({"horusecCliLogFilePath": str(repo.marker)}))
    repo.write("app.js", "const password = 'hunter2hunter2';\n")
    monkeypatch.chdir(repo.root)  # Horusec's default configuration is in the working folder
    _run(horusec_scanner.scan(str(repo.root)))
    assert not repo.marker.exists()
