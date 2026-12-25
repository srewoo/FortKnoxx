from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fortknoxx_broker.app import create_app
from fortknoxx_broker.config import Settings
from fortknoxx_broker.policy import (
    PolicyError,
    Profile,
    build_run_argv,
    default_profiles,
    job_mount,
    resolve_job_dir,
)
from fortknoxx_broker.runner import RunResult

TOKEN = "broker-token-1"
JOB = "job-0123456789"


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str, int]] = []

    async def run(self, argv, *, name, timeout_s):
        self.calls.append((argv, name, timeout_s))
        return RunResult(0, False, "out", "", 1.0)

    async def available(self):
        return True

    async def inspect_image(self, image):
        return {"Id": "sha256:abc", "RepoDigests": [], "Config": {"User": "1000"}} if image == "present:1" else None


def make_settings(tmp_path: Path, **overrides) -> Settings:
    base = {
        "token_hashes": (hashlib.sha256(TOKEN.encode()).hexdigest(),),
        "scan_work_root": tmp_path,
        "scan_work_host_root": "/srv/fortknoxx/scan_work",
        "profiles": default_profiles({"BROKER_ZAP_NETWORK": "fortknoxx_scan_targets"}),
    }
    base.update(overrides)
    s = Settings(**base)
    s.validate()
    return s


@pytest.fixture
def ctx(tmp_path):
    (tmp_path / JOB).mkdir()
    runner = FakeRunner()
    client = TestClient(create_app(make_settings(tmp_path), runner=runner))
    return client, runner, tmp_path


def auth():
    return {"Authorization": f"Bearer {TOKEN}"}


def run_body(**kw):
    body = {"profile": "zap", "job_id": JOB, "args": ["zap.sh", "-cmd", "-autorun", "/zap/wrk/plan.yaml"]}
    body.update(kw)
    return body


# --------------------------------------------------------------------- policy


def test_default_zap_profile_is_digest_pinned():
    assert default_profiles({})["zap"].pinned


CONFINED = {"BROKER_ZAP_NETWORK": "fortknoxx_scan_targets"}


def test_argv_always_carries_the_sandbox_flags():
    argv = build_run_argv(
        default_profiles(CONFINED)["zap"], job_id=JOB, mount=["-v", f"/h/{JOB}:/zap/wrk:rw"],
        args=["zap.sh", "-cmd"], require_digest=True,
    )
    for flag in ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                 "--user=1000:1000", "--pids-limit=512"):
        assert flag in argv
    assert "--privileged" not in argv
    assert not any("docker.sock" in a for a in argv)
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert mounts == [f"/h/{JOB}:/zap/wrk:rw"]
    assert "--network=fortknoxx_scan_targets" in argv
    image_at = argv.index(default_profiles(CONFINED)["zap"].image)
    assert argv[image_at + 1:] == ["zap.sh", "-cmd"], "request args land only after the image (container command)"


def test_unpinned_image_refused_when_digest_required():
    prof = Profile(name="x", image="ghcr.io/zaproxy/zaproxy:stable", workdir_mount="/w")
    with pytest.raises(PolicyError, match="not pinned"):
        build_run_argv(prof, job_id=JOB, mount=["-v", "/h:/w"], args=["a"], require_digest=True,
                       require_confined_network=False)
    assert build_run_argv(prof, job_id=JOB, mount=["-v", "/h:/w"], args=["a"], require_digest=False,
                          require_confined_network=False)


@pytest.mark.parametrize("args", [["sh", "-c", "id"], ["--privileged"], ["bash"]])
def test_commands_outside_the_profile_allowlist_are_refused(args):
    with pytest.raises(PolicyError, match="not allowed"):
        build_run_argv(default_profiles(CONFINED)["zap"], job_id=JOB, mount=["-v", "/h:/w"], args=args,
                       require_digest=True)


@pytest.mark.parametrize("network", ["bridge", "host", "default", ""])
def test_a_scanner_is_refused_on_a_network_that_routes_anywhere(network):
    """A scanner on the shared default bridge (or the host stack) can leave the
    engagement by following a redirect; the operator must name a network."""
    prof = Profile(name="zap", image=default_profiles({})["zap"].image, workdir_mount="/w", network=network)
    with pytest.raises(PolicyError, match="host|unconfined"):
        build_run_argv(prof, job_id=JOB, mount=["-v", "/h:/w"], args=["zap.sh"], require_digest=True)


def test_the_host_network_is_refused_even_with_confinement_switched_off():
    prof = Profile(name="zap", image=default_profiles({})["zap"].image, workdir_mount="/w", network="host")
    with pytest.raises(PolicyError, match="host"):
        build_run_argv(prof, job_id=JOB, mount=["-v", "/h:/w"], args=["zap.sh"], require_digest=True,
                       require_confined_network=False)


def test_confinement_can_be_waived_deliberately():
    argv = build_run_argv(default_profiles({})["zap"], job_id=JOB, mount=["-v", "/h:/w"], args=["zap.sh"],
                          require_digest=True, require_confined_network=False)
    assert "--network=bridge" in argv


@pytest.mark.parametrize("job_id", ["../etc", "a/b", "short", "x" * 65, "-leadingdash1", ""])
def test_bad_job_ids_are_refused(tmp_path, job_id):
    with pytest.raises(PolicyError):
        resolve_job_dir(tmp_path, job_id)


def test_symlinked_job_dir_is_refused(tmp_path):
    outside = tmp_path.parent / "outside-target"
    outside.mkdir(exist_ok=True)
    os.symlink(outside, tmp_path / "job-symlinked1")
    with pytest.raises(PolicyError):
        resolve_job_dir(tmp_path, "job-symlinked1")


def test_missing_job_dir_is_refused(tmp_path):
    with pytest.raises(PolicyError, match="does not exist"):
        resolve_job_dir(tmp_path, "job-not-there-1")


# --------------------------------------------------------------------- settings


def test_settings_refuse_to_start_without_callers(tmp_path):
    with pytest.raises(ValueError, match="BROKER_TOKEN_HASHES"):
        make_settings(tmp_path, token_hashes=())


def test_settings_reject_plaintext_tokens(tmp_path):
    with pytest.raises(ValueError, match="sha256"):
        make_settings(tmp_path, token_hashes=("not-a-hash",))


def test_volume_mount_is_scoped_to_one_job():
    prof = default_profiles({})["zap"]
    assert job_mount(prof, JOB, volume="fkx_scan_work", host_root=None) == [
        "--mount", f"type=volume,src=fkx_scan_work,dst=/zap/wrk,volume-subpath={JOB}",
    ]
    with pytest.raises(PolicyError):
        job_mount(prof, "../x", volume="v", host_root=None)


def test_settings_need_exactly_one_work_location(tmp_path):
    with pytest.raises(ValueError, match="exactly one"):
        make_settings(tmp_path, scan_work_host_root=None)
    with pytest.raises(ValueError, match="exactly one"):
        make_settings(tmp_path, scan_work_volume="v")
    with pytest.raises(ValueError, match="valid volume"):
        make_settings(tmp_path, scan_work_host_root=None, scan_work_volume="bad,name")


def test_settings_from_env_defaults_to_requiring_digests(tmp_path):
    s = Settings.from_env({
        "BROKER_TOKEN_HASHES": hashlib.sha256(b"t").hexdigest(),
        "BROKER_SCAN_WORK_HOST_ROOT": "/srv/x/",
    })
    assert s.require_digest is True
    assert s.scan_work_host_root == "/srv/x"


# --------------------------------------------------------------------- http


def test_requests_without_a_valid_token_are_rejected(ctx):
    client, runner, _ = ctx
    assert client.post("/v1/run", json=run_body()).status_code == 401
    assert client.post("/v1/run", json=run_body(), headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/v1/status").status_code == 401
    assert runner.calls == []


def test_allowed_run_uses_host_path_for_the_mount(ctx):
    client, runner, _ = ctx
    r = client.post("/v1/run", json=run_body(timeout_s=20000), headers=auth())
    assert r.status_code == 200, r.text
    assert r.json()["returncode"] == 0
    argv, name, timeout = runner.calls[0]
    assert f"/srv/fortknoxx/scan_work/{JOB}:/zap/wrk:rw" in argv
    assert name == f"fkx-zap-{JOB}"
    assert timeout == 3600, "timeout is capped by the profile"


def test_unknown_profile_and_fields_are_refused(ctx):
    client, runner, _ = ctx
    assert client.post("/v1/run", json=run_body(profile="alpine"), headers=auth()).status_code == 403
    assert client.post("/v1/run", json={**run_body(), "privileged": True}, headers=auth()).status_code == 422
    assert client.post("/v1/run", json=run_body(job_id="../../etc"), headers=auth()).status_code == 403
    assert runner.calls == []


def test_status_reports_pinning(ctx):
    client, _, _ = ctx
    body = client.get("/v1/status", headers=auth()).json()
    assert body["docker"] is True
    assert body["profiles"]["zap"]["pinned"] is True


def test_inspect_image(ctx):
    client, _, _ = ctx
    assert client.post("/v1/inspect-image", json={"image": "present:1"}, headers=auth()).json()["Config"]["User"] == "1000"
    assert client.post("/v1/inspect-image", json={"image": "absent:1"}, headers=auth()).status_code == 404
    assert client.post("/v1/inspect-image", json={"image": "--help"}, headers=auth()).status_code == 400


def test_healthz_needs_no_token(ctx):
    client, _, _ = ctx
    assert client.get("/healthz").json() == {"ok": True}
