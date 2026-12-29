"""The browser profile: present only when an image is named, and never less sandboxed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fortknoxx_broker.app import create_app
from fortknoxx_broker.policy import PolicyError, build_run_argv, default_profiles
from test_broker import JOB, FakeRunner, auth, make_settings

SECCOMP = Path(__file__).resolve().parents[1] / "seccomp"
IMAGE_ID = "sha256:" + "a" * 64
ENV = {"BROKER_BROWSER_IMAGE": IMAGE_ID, "BROKER_BROWSER_NETWORK": "fortknoxx_scan_targets",
       "BROKER_BROWSER_SECCOMP": str(SECCOMP / "chromium.json"),
       "BROKER_ZAP_NETWORK": "fortknoxx_scan_targets"}  # fmt: skip


def argv(profile_env: dict[str, str] = ENV, **over) -> list[str]:
    profile = default_profiles(profile_env)["browser"]
    values = {"job_id": JOB, "mount": ["-v", f"/h/{JOB}:/job:rw"], "args": ["/job"], "require_digest": True}
    return build_run_argv(profile, **{**values, **over})


def test_there_is_no_browser_profile_until_an_image_is_named():
    assert "browser" not in default_profiles({})


def test_a_locally_built_image_is_pinned_by_its_id():
    assert default_profiles(ENV)["browser"].pinned


def test_an_image_named_by_tag_is_refused():
    with pytest.raises(PolicyError, match="not pinned"):
        argv({**ENV, "BROKER_BROWSER_IMAGE": "fkx-browser-runner:dev"})


def test_the_container_gets_the_seccomp_profile_shared_memory_and_an_init():
    line = argv()
    for flag in ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user=1000:1000",
                 f"--security-opt=seccomp={SECCOMP / 'chromium.json'}", "--shm-size=1g", "--init",
                 "--network=fortknoxx_scan_targets"):  # fmt: skip
        assert flag in line
    assert not any("unconfined" in part or part == "--privileged" or "--ipc" in part for part in line)
    assert line[-2:] == [IMAGE_ID, "/job"]


def test_without_a_seccomp_profile_there_is_no_browser():
    missing = {**ENV, "BROKER_BROWSER_SECCOMP": "/nowhere/chromium.json"}
    assert "browser" not in default_profiles(missing)


def test_only_the_job_directory_may_be_passed_to_the_runner():
    with pytest.raises(PolicyError):
        argv(args=["--no-sandbox"])


def test_the_browser_runs_on_its_own_slot():
    """A long scanner job must not hold up a login, and only one browser runs at a time."""
    assert default_profiles(ENV)["browser"].own_slots == 1
    assert default_profiles(ENV)["zap"].own_slots is None


def test_a_browser_job_runs_through_the_api(tmp_path):
    (tmp_path / JOB).mkdir()
    runner = FakeRunner()
    settings = make_settings(tmp_path, profiles=default_profiles(ENV))
    client = TestClient(create_app(settings, runner=runner))
    body = {"profile": "browser", "job_id": JOB, "args": ["/job"]}
    assert client.post("/v1/run", json=body, headers=auth()).status_code == 200
    assert runner.calls[0][2] == 330


def test_the_seccomp_profile_is_the_default_plus_one_rule():
    base = json.loads((SECCOMP / "base-default.json").read_text())
    ours = json.loads((SECCOMP / "chromium.json").read_text())
    assert ours["syscalls"][:-1] == base["syscalls"]
    assert ours["syscalls"][-1] == {"names": ["clone", "setns", "unshare", "chroot"], "action": "SCMP_ACT_ALLOW"}
    assert {k: v for k, v in ours.items() if k != "syscalls"} == {k: v for k, v in base.items() if k != "syscalls"}
    assert "io_uring" not in json.dumps(ours)


def test_a_crawl_has_its_own_profile_with_a_longer_limit(tmp_path):
    seccomp = tmp_path / "chromium.json"
    seccomp.write_text("{}")
    env = {"BROKER_BROWSER_IMAGE": "fkx@sha256:" + "a" * 64, "BROKER_BROWSER_SECCOMP": str(seccomp)}
    profiles = default_profiles(env)
    assert profiles["browser-scan"].max_timeout_s == 1830 and profiles["browser"].max_timeout_s == 330
    assert profiles["browser-scan"].own_slots == 1 and profiles["browser-scan"].seccomp == str(seccomp)
    assert "browser-scan" not in default_profiles({})
