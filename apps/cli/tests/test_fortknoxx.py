"""The command line tool against a local HTTP server."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fortknoxx  # noqa: E402

BREACH = {"severity": "high", "title": "SQLi\n::set-output name=x::y", "file_path": "a.py", "line_start": 3}
GATE = {"passed": True, "breaches": [], "breach_count": 0, "reasons": [], "scan_status": "completed"}


@pytest.fixture
def server(monkeypatch):
    state = {"statuses": ["queued", "completed"], "gate": GATE, "requests": [], "code": 200}

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, method):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else None
            state["requests"].append((method, self.path, body, self.headers["Authorization"]))
            if self.path.endswith("/gate"):
                data = state["gate"]
            elif self.path.endswith("/sarif"):
                data = {"version": "2.1.0"}
            elif method == "POST":
                data = {"scan_id": "s1"}
            else:
                left = state["statuses"]
                data = {"id": "s1", "status": left.pop(0) if len(left) > 1 else left[0], "error_message": "why"}
            if state["code"] != 200:
                data = {"detail": "Permission denied"}
            raw = json.dumps(data).encode()
            self.send_response(state["code"])
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self._answer("GET")

        def do_POST(self):
            self._answer("POST")

        def log_message(self, *_):
            pass

    http = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    monkeypatch.setenv("FORTKNOXX_URL", f"http://127.0.0.1:{http.server_port}")
    monkeypatch.setenv("FORTKNOXX_TOKEN", "t0ken")
    monkeypatch.setattr(fortknoxx, "POLL_S", 0.01)
    yield state
    http.shutdown()
    http.server_close()


def test_a_clean_change_passes_and_writes_sarif(server, tmp_path):
    out = tmp_path / "r.sarif"
    args = ["diff", "github_1", "--base", "main", "--commit", "a" * 40, "--pull-request", "4", "--sarif", str(out)]
    assert fortknoxx.main(args) == 0
    method, path, body, auth = server["requests"][0]
    assert (method, path, auth) == ("POST", "/api/scans/github_1/diff", "Bearer t0ken")
    assert body == {"base": "main", "commit_sha": "a" * 40, "pull_request": 4}
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_a_breach_fails_the_build_without_leaking_ci_commands(server, capsys):
    server["gate"] = {**GATE, "passed": False, "breaches": [BREACH], "breach_count": 1, "reasons": ["1 finding"]}
    assert fortknoxx.main(["scan", "github_1"]) == 1
    out = capsys.readouterr().out
    assert "a.py:3" in out and "::" not in out


@pytest.mark.parametrize("status", ["failed", "cancelled", "timed_out"])
def test_a_scan_without_a_result_is_not_a_pass(server, status, capsys):
    server["statuses"] = [status]
    assert fortknoxx.main(["scan", "github_1"]) == 2
    assert "why" in capsys.readouterr().err


def test_an_incomplete_scan_is_no_verdict(server):
    server["statuses"] = ["partial"]
    server["gate"] = {**GATE, "passed": False, "scan_status": "partial", "reasons": ["Scan status is partial"]}
    assert fortknoxx.main(["scan", "github_1"]) == 2


def test_waiting_has_a_limit(server, capsys):
    server["statuses"] = ["running"]
    assert fortknoxx.main(["scan", "github_1", "--timeout", "0.05"]) == 2
    assert "did not end" in capsys.readouterr().err


def test_a_refused_token(server, capsys):
    server["code"] = 403
    assert fortknoxx.main(["scan", "github_1"]) == 2
    assert "Permission denied (HTTP 403)" in capsys.readouterr().err


@pytest.mark.parametrize("url", ["http://fortknoxx.example.com", "file:///etc/passwd", ""])
def test_the_token_is_never_sent_unencrypted(monkeypatch, url):
    monkeypatch.setenv("FORTKNOXX_URL", url)
    monkeypatch.setenv("FORTKNOXX_TOKEN", "t")
    assert fortknoxx.main(["gate", "s1"]) == 2
