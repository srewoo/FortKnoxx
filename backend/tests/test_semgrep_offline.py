"""sast-wrappers/V8: without the rule registry the local rules still run, and the gap is said.

Real Semgrep. The registry is made unreachable by pointing Semgrep's proxy at a
port on localhost that nothing listens on.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import socket
import threading

import pytest

from engines import sast_config
from services.scan_pipeline import core_runners
from services.scan_pipeline.tracking import run_scanner_with_tracking
from utils.scanner_health import ScanExecutionReport


def _closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


_FLAWED = (
    "from flask import Flask, render_template_string, request\n\napp = Flask(__name__)\n\n\n"
    "@app.route('/')\ndef hello():\n    return render_template_string(request.args['t'])\n"
)


def _scan_with_semgrep(path) -> tuple[list[dict], dict]:
    report = ScanExecutionReport(scan_id="s")
    results = asyncio.run(
        run_scanner_with_tracking(
            "semgrep", lambda: core_runners.run_semgrep_scan(str(path)), report, timeout_seconds=600
        )
    )
    return results, report.scanner_details["semgrep"]


def test_local_rules_still_report_when_the_registry_is_unreachable(tmp_path, monkeypatch):
    if core_runners.resolve_semgrep() is None:
        pytest.skip("no runnable semgrep in this environment")
    proxy = f"http://127.0.0.1:{_closed_port()}"
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, proxy)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sast_config, "SEMGREP_REGISTRY_PACKS", ("p/python",))
    monkeypatch.delenv("FORTKNOXX_SEMGREP_REGISTRY", raising=False)
    (tmp_path / "app.py").write_text(_FLAWED)

    results, detail = _scan_with_semgrep(tmp_path)

    assert any("fortknoxx" in r["check_id"] for r in results)
    assert detail["status"] == "failed"
    assert "registry rule packs" in detail["error_message"]
    assert "only the local rules ran" in detail["error_message"]


# What a proxy or a broken mirror can answer with, status 200, in place of a rule file.
_JUNK = {
    "web page": b"<!DOCTYPE html><html><body>Access blocked</body></html>",
    "JSON error": b'{"error":"blocked"}',
    "broken YAML": b"<html>\n<style>a: b: c</style>\n\tError: blocked\n</html>\n",
    "incomplete rule": b"rules:\n- id: x\n  message: m\n",
    "binary": b"\x1f\x8b\x08\x00garbage",
}
_GOOD_PACK = (
    b"rules:\n- id: from-registry\n  message: m\n  severity: ERROR\n  languages: [python]\n"
    b"  pattern: render_template_string(...)\n"
)
_BROKEN_RULE = "rules:\n- id: x\n  message: m\n"


@contextlib.contextmanager
def _registry(monkeypatch, body: bytes):
    """A rule registry on localhost that answers every request with ``body``."""

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the base class's name
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SEMGREP_URL", f"http://127.0.0.1:{server.server_address[1]}")
    monkeypatch.setattr(sast_config, "SEMGREP_REGISTRY_PACKS", ("p/python",))
    monkeypatch.delenv("FORTKNOXX_SEMGREP_REGISTRY", raising=False)
    monkeypatch.delenv("FORTKNOXX_SEMGREP_RULES", raising=False)
    try:
        yield
    finally:
        server.shutdown()


@pytest.mark.parametrize("body", _JUNK.values(), ids=_JUNK.keys())
def test_local_rules_still_report_when_the_registry_answers_with_junk(tmp_path, monkeypatch, body):
    if core_runners.resolve_semgrep() is None:
        pytest.skip("no runnable semgrep in this environment")
    (tmp_path / "app.py").write_text(_FLAWED)

    with _registry(monkeypatch, body):
        results, detail = _scan_with_semgrep(tmp_path)

    assert any("fortknoxx" in r["check_id"] for r in results)
    assert detail["status"] == "failed"
    assert "only the local rules ran" in detail["error_message"]
    assert "could not load" not in detail["error_message"]  # our own rules are not to blame


def test_a_broken_built_in_rule_does_not_cost_the_registry_rules(tmp_path, monkeypatch):
    if core_runners.resolve_semgrep() is None:
        pytest.skip("no runnable semgrep in this environment")
    broken, target = tmp_path / "rules", tmp_path / "code"
    broken.mkdir()
    target.mkdir()
    (broken / "broken.yaml").write_text(_BROKEN_RULE)
    (target / "app.py").write_text(_FLAWED)
    monkeypatch.setattr(sast_config, "CUSTOM_RULES_DIR", broken)

    with _registry(monkeypatch, _GOOD_PACK):
        results, detail = _scan_with_semgrep(target)

    assert [r["check_id"].rsplit(".", 1)[-1] for r in results] == ["from-registry"]
    assert detail["status"] == "failed"
    assert str(broken) in detail["error_message"]


@pytest.mark.parametrize("content", [_BROKEN_RULE, "rules:\n- id: a: b\n"], ids=["schema", "yaml"])
def test_a_broken_rule_file_of_your_own_costs_only_that_file(tmp_path, monkeypatch, content):
    if core_runners.resolve_semgrep() is None:
        pytest.skip("no runnable semgrep in this environment")
    own, target = tmp_path / "own.yaml", tmp_path / "code"
    own.write_text(content)
    target.mkdir()
    (target / "app.py").write_text(_FLAWED)

    with _registry(monkeypatch, _GOOD_PACK):
        monkeypatch.setenv("FORTKNOXX_SEMGREP_RULES", str(own))
        results, detail = _scan_with_semgrep(target)

    found = {r["check_id"].rsplit(".", 1)[-1] for r in results}
    assert "from-registry" in found and len(found) > 1  # registry and built-in rules both ran
    assert str(own) in detail["error_message"]


def test_local_rules_run_alone_when_the_registry_packs_use_up_the_time(tmp_path, monkeypatch):
    """A registry answering 500 is retried pack after pack until the subprocess times out."""
    import json
    import subprocess

    from scanners.problems import start_collecting

    local = tmp_path / "rules"
    local.mkdir()
    calls: list[tuple[list[str], int]] = []

    def stub(_bin, _target, configs, timeout, _extra, _writable):
        calls.append((list(configs), timeout))
        if "p/python" in configs:
            raise subprocess.TimeoutExpired(cmd=["semgrep", "--config", "p/python" * 200], timeout=timeout)
        found = {
            "check_id": "fortknoxx.x",
            "path": "a.py",
            "start": {"line": 1},
            "end": {"line": 1},
            "extra": {},
        }
        return subprocess.CompletedProcess([], 1, json.dumps({"results": [found], "errors": []}), "")

    monkeypatch.setattr(sast_config, "_invoke", stub)
    problems = start_collecting()
    results, _ = sast_config.run_semgrep(
        "semgrep", str(tmp_path), configs=["p/python", str(local)], timeout=900
    )

    assert [r["check_id"] for r in results] == ["fortknoxx.x"]
    assert calls == [(["p/python", str(local)], 900), ([str(local)], sast_config.LOCAL_RETRY_S)]
    (said,) = problems
    assert "registry rule packs" in said and "only the local rules ran" in said and len(said) < 300


def test_a_timeout_with_only_local_rules_is_still_a_timeout(tmp_path, monkeypatch):
    import subprocess

    local = tmp_path / "rules"
    local.mkdir()

    def stub(*_args):
        raise subprocess.TimeoutExpired(cmd=["semgrep"], timeout=5)

    monkeypatch.setattr(sast_config, "_invoke", stub)
    with pytest.raises(subprocess.TimeoutExpired):
        sast_config.run_semgrep("semgrep", str(tmp_path), configs=[str(local)], timeout=5)
