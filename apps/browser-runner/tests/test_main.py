"""The container's entry point: the job file is consumed, the result written."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from login_app import PASSWORD, USER

pytestmark = pytest.mark.usefixtures("chromium")
SRC = Path(__file__).resolve().parents[1] / "src"


def test_the_job_file_is_deleted_and_no_secret_is_printed(app, tmp_path):
    base = f"http://app.test:{app.port}"
    job = {"version": 1, "mode": "login", "login_url": f"{base}/cookie-login", "check_origin": base,
           "username": USER, "password": PASSWORD, "deadline_s": 40,
           "pins": [{"host": "app.test", "port": app.port, "ip": "127.0.0.1", "kind": "target"}]}  # fmt: skip
    (tmp_path / "job.json").write_text(json.dumps(job))
    done = subprocess.run([sys.executable, "-m", "fkx_browser", str(tmp_path)], cwd=SRC,
                          capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "job.json").exists()
    assert json.loads((tmp_path / "result.json").read_text())["outcome"] == "ok"
    assert PASSWORD not in done.stdout + done.stderr and USER not in done.stdout + done.stderr


def test_a_job_that_is_not_a_job_is_refused(tmp_path):
    (tmp_path / "job.json").write_text('{"mode": "login", "surprise": 1}')
    done = subprocess.run([sys.executable, "-m", "fkx_browser", str(tmp_path)], cwd=SRC,
                          capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    assert done.returncode == 2 and not (tmp_path / "result.json").exists()


def test_a_crawl_job_is_run_as_a_crawl(tmp_path):
    job = {"mode": "crawl", "target_url": "http://app.test:9/", "changes_state": "logout",
           "side_effect_words": "pay", "identities": [{"name": "anonymous"}], "max_seconds": 20,
           "pins": [{"host": "app.test", "port": 9, "ip": "127.0.0.1", "kind": "target"}]}  # fmt: skip
    (tmp_path / "job.json").write_text(json.dumps(job))
    done = subprocess.run([sys.executable, "-m", "fkx_browser", str(tmp_path)], cwd=SRC,
                          capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr
    last = json.loads((tmp_path / "events.jsonl").read_text().splitlines()[-1])
    assert last["kind"] == "done" and last["identities"][0]["loaded"] is False
