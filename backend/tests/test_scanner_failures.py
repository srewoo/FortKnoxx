"""Every scanner must say so when its tool breaks, instead of reporting a clean result.

Fault injection: the tool behind each catalogued scanner crashes, hangs or
prints garbage. Whatever the wrapper does internally, the scan has to end up
with a failed scanner.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner_contracts import fixtures as F
from scanner_contracts.cases import by_scanner
from services.scan_pipeline.collect import ALL_SCANNERS
from services.scan_pipeline.tracking import ScanContext, run_scanner_with_tracking
from settings.models import ScannerSettings
from utils import scanner_proc
from utils.scanner_health import ScanExecutionReport

FILES = {name: case.files for name, case in by_scanner().items()} | {
    "brakeman": {
        "Gemfile": "gem 'rails'\n",
        "config/application.rb": "module A; end\n",
        "app/a.rb": "x = 1\n",
    },
    "nuclei": {"docker-compose.yml": "services: {}\n", "Dockerfile": "FROM x\n", "nginx.conf": "server {}\n"},
    "spotbugs": {
        "pom.xml": "<project/>",
        "target/classes/A.class": "x",
        "src/A.java": "class A {}",
        "a.jar": "x",
    },
    "pydeps": {"pkg/__init__.py": "", "pkg/a.py": "import os\n"},
    "zap": {"index.html": "<p>"},
    "codeql": {"app.py": F.FLASK_SQLI},
    "promptfoo": {"promptfooconfig.yaml": "prompts: []\n"},
    "schemathesis": {"openapi.json": json.dumps({"openapi": "3.0.0", "paths": {}})},
}
# Built-in analysers: there is no external tool that could fail.
IN_PROCESS = {
    "api_fuzzer", "agent_skill_scanner", "ci_workflow_scanner", "dependency_confusion_scanner",
    "business_logic", "llm_security", "auth_scanner", "zap",
}  # fmt: skip
# pydeps prints a report for people, so there is no format to check it against.
# The other four print one line per finding: no output is how they say "nothing found".
UNDETECTABLE = {("pydeps", "garbage")} | {(s, "silent") for s in ("trufflehog", "flake8", "pydeps", "nuclei")}
EXTERNAL = [spec for spec in ALL_SCANNERS if spec.name not in IN_PROCESS]


def _is_probe(cmd) -> bool:
    return any(str(a) in {"--version", "version", "-version", "--help", "-V"} for a in cmd[1:3])


class _Process:
    """asyncio subprocess double."""

    def __init__(self, code, out, hang=False):
        self.returncode, self._out, self._hang, self.pid = code, out, hang, 1

    async def communicate(self, *_):
        if self._hang:
            raise TimeoutError
        return self._out.encode(), b"boom"

    async def wait(self):
        return self.returncode

    def kill(self):
        pass

    terminate = kill


@pytest.fixture
def broken(monkeypatch):
    def install(fault):
        code, out = {
            "crash": (2, ""),
            "garbage": (0, "Traceback: not a report"),
            "hang": (0, ""),
            "silent": (0, ""),
        }[fault]
        err = "" if fault == "silent" else "boom"

        def run(cmd, *_, **kwargs):
            if _is_probe(cmd):
                return subprocess.CompletedProcess(cmd, 0, "1.0", "")
            if fault == "hang":
                raise subprocess.TimeoutExpired(cmd, 1)
            text = kwargs.get("text") or kwargs.get("encoding")
            return subprocess.CompletedProcess(
                cmd, code, out if text else out.encode(), err if text else err.encode()
            )

        async def spawn(*cmd, **_):
            return _Process(0, "1.0") if _is_probe(cmd) else _Process(code, out, hang=fault == "hang")

        monkeypatch.setattr(scanner_proc, "run", run)
        monkeypatch.setattr(scanner_proc, "create_subprocess_exec", spawn)
        monkeypatch.setattr(shutil, "which", lambda name, *_, **__: f"/usr/bin/{name}")
        exists = __import__("os").path.exists
        monkeypatch.setattr("os.path.exists", lambda p: "nuclei" in str(p) or exists(p))

    return install


def _context(repo: Path) -> ScanContext:
    settings = ScannerSettings(schemathesis_base_url="http://127.0.0.1:9", kube_hunter_remote="127.0.0.1")
    return ScanContext(
        repo_id="r", scan_id="s", repo_path=str(repo), settings=settings,
        limits=SimpleNamespace(ai_scanner_timeout=30), repo_stats=SimpleNamespace(is_large_repo=False),
        report=ScanExecutionReport(scan_id="s"), api_keys={"openai_api_key": "k", "snyk_token": "t"},
    )  # fmt: skip


@pytest.mark.parametrize("fault", ["crash", "hang", "garbage", "silent"])
@pytest.mark.parametrize("spec", EXTERNAL, ids=lambda s: s.name)
def test_a_broken_tool_is_reported(spec, fault, broken, tmp_path):
    if (spec.name, fault) in UNDETECTABLE:
        pytest.skip("no machine-readable output")
    for name, text in FILES.get(spec.name, {"a.txt": "x"}).items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (tmp_path / ".git").mkdir()
    broken(fault)
    context = _context(tmp_path)
    asyncio.run(run_scanner_with_tracking(spec.name, lambda: spec.run(context), context.report))
    detail = context.report.scanner_details[spec.name]
    assert detail["status"] == "failed", f"{spec.name} hid the {fault}: {detail}"
