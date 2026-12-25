"""A published figure can be traced to a run: versions, rules, dataset, source, spread."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from benchmarks.harness import scanners as scanners_mod

from .harness_support import make_dataset, result_of, run_cli, table_of


def test_should_record_versions_dataset_and_source_state(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    code, out = run_cli(tmp_path, monkeypatch, "bandit")
    assert code == 0
    meta = result_of(out)["provenance"]
    assert meta["tools"]["bandit"].startswith("bandit ")
    assert meta["tools"]["python"]
    assert len(meta["dataset"]["content_sha256"]) == 64 and meta["dataset"]["files"] == 3
    assert set(meta["source"]) >= {"commit", "dirty"}


def test_should_not_reach_the_rule_registry_from_a_harness_test():
    from engines.sast_config import uses_registry

    assert not uses_registry()


def test_should_change_the_dataset_digest_when_a_case_changes(tmp_path, monkeypatch):
    from benchmarks.harness.provenance import dataset_revision

    root = make_dataset(tmp_path, monkeypatch)
    before = dataset_revision(root, [root])["content_sha256"]
    (root / "sql_good.py").write_text("changed = 1\n")
    assert dataset_revision(root, [root])["content_sha256"] != before


class _Registry(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.endswith("p/xss"):
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"rules of {self.path}".encode())

    def log_message(self, *args):
        pass


class _RegistryServer(ThreadingHTTPServer):
    # Packs are fetched in parallel; the default backlog of 5 resets some connections.
    request_queue_size = 64


def test_should_record_a_digest_per_registry_pack(monkeypatch):
    from benchmarks.harness.provenance import rule_versions

    server = _RegistryServer(("127.0.0.1", 0), _Registry)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("SEMGREP_URL", f"http://127.0.0.1:{server.server_port}")
        # urllib would otherwise send this loopback request through a configured proxy.
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.setenv(name, "127.0.0.1,localhost")
        monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "1")
        rules = rule_versions()
    finally:
        server.shutdown()
        server.server_close()
    assert rules["registry"]["p/java"] == hashlib.sha256(b"rules of /c/p/java").hexdigest()
    assert rules["registry"]["p/xss"].startswith("unavailable")
    assert all(len(v) == 64 for v in rules["local"].values()) and rules["local"]


def test_should_report_the_spread_over_repeated_runs(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    hits = iter([True, False, True])

    def flaky(binary, target, **kwargs):
        row = {"path": f"{target}/sql_bad.py", "start": {"line": 8}, "extra": {"metadata": {"cwe": "CWE-89"}}}
        return ([row] if next(hits) else []), []

    monkeypatch.setattr(scanners_mod, "run_semgrep", flaky)
    monkeypatch.setattr(scanners_mod, "_semgrep_bin", lambda: "semgrep")
    code, out = run_cli(tmp_path, monkeypatch, "semgrep", "--repeat", "3")
    assert code == 0
    repeat = result_of(out)["repeat"]
    assert repeat["runs"] == 3
    assert repeat["spread"]["semgrep"]["recall"] == {"min": 0.0, "median": 1.0, "max": 1.0}
    assert "Spread over 3 runs" in table_of(out)


def test_should_refuse_a_repeat_count_below_one(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        run_cli(tmp_path, monkeypatch, "bandit", "--repeat", "0")


def test_should_leave_a_history_summary_for_a_published_run(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    code, _ = run_cli(tmp_path, monkeypatch, "bandit", "--publish-date", "2026-12-24")
    assert code == 0
    path = tmp_path / "repo" / "docs" / "benchmarks" / "history" / "2026-12-24-go_suite.json"
    summary = json.loads(path.read_text())
    assert summary["date"] == "2026-12-24" and summary["dataset"] == "go_suite"
    assert summary["overall"][0]["scanner"] == "bandit"
    assert summary["provenance"]["tools"]["bandit"]
    assert "predictions" not in summary


def test_should_leave_no_history_for_a_failed_run_or_without_a_date(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    history = tmp_path / "repo" / "docs" / "benchmarks" / "history"
    run_cli(tmp_path, monkeypatch, "bandit")
    run_cli(tmp_path, monkeypatch, "nope", "--publish-date", "2026-12-24")
    assert not history.exists()


def test_should_refuse_a_publish_date_that_is_not_a_date(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        run_cli(tmp_path, monkeypatch, "bandit", "--publish-date", "../../x")
