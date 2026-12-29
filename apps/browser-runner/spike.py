"""Step 0: does a sandboxed Chromium start under exactly the flags the broker uses?

    python spike.py fkx-browser-runner:dev [--without-seccomp]

Needs Docker. Starts one fixture application and one runner container on a
network of its own with no route out, and removes all of it afterwards. The
docker line is built by the broker's own policy, so it cannot drift from it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scanner-broker" / "src"))

from fortknoxx_broker.policy import build_run_argv, default_profiles  # noqa: E402

NET, APP, JOB_ID, PORT = "fkx-spike-net", "fkx-spike-app", "spike-login-0001", 8000
SPA_PORT, CRAWL_ID = 8001, "spike-crawl-0001"
_SERVE = """import sys, time
sys.path.insert(0, "/app")
import login_app, spa_app
spa = spa_app.SpaApp()
with login_app.serve(login_app.LoginApp(), "0.0.0.0", %d), spa_app.serve(spa, "0.0.0.0", %d):
    while True:
        time.sleep(1)
        print("writes=%%d" %% len(spa.writes()), flush=True)
""" % (PORT, SPA_PORT)


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300, check=False)
    if check and done.returncode:
        raise SystemExit(f"docker {args[0]} failed: {done.stderr.strip()[:400]}")
    return done.stdout.strip()


def _job(address: str) -> dict:
    base = f"http://app.test:{PORT}"
    return {"version": 1, "mode": "login", "login_url": f"{base}/login", "check_origin": base,
            "username": "alice@example.test", "password": "correct horse 42!", "deadline_s": 90,
            "pins": [{"host": "app.test", "port": PORT, "ip": address, "kind": "target"}]}  # fmt: skip


def _crawl_job(address: str) -> dict:
    return {"mode": "crawl", "target_url": f"http://app.test:{SPA_PORT}/", "changes_state": "logout|reset|delete",
            "side_effect_words": "delete|buy|pay", "identities": [{"name": "anonymous"}], "max_seconds": 120,
            "pins": [{"host": "app.test", "port": SPA_PORT, "ip": address, "kind": "target"}]}  # fmt: skip


def _crawl(image_id: str, job_dir: Path, address: str) -> int:
    """The crawl in the same sandbox: routes are seen and the fixture receives no write."""
    job_dir.mkdir()
    job_dir.chmod(0o777)
    (job_dir / "job.json").write_text(json.dumps(_crawl_job(address)))
    (job_dir / "job.json").chmod(0o666)
    line = _run_line(image_id, job_dir, True, profile="browser-scan", job_id=CRAWL_ID)
    done = subprocess.run(line, capture_output=True, text=True, timeout=300, check=False)
    print(f"crawl exit={done.returncode} {done.stdout.strip()} {done.stderr.strip()[-600:]}")
    events = job_dir / "events.jsonl"
    if not events.is_file():
        print("no events file")
        return 1
    lines = [json.loads(text) for text in events.read_text().splitlines()]
    summary, paths = lines[-1], sorted({e["path"] for e in lines[:-1] if not e["held"]})
    time.sleep(3)
    writes = docker("logs", "--tail", "1", APP)
    print(f"sandboxed={summary['sandboxed']} identities={summary['identities']}")
    print(f"paths={paths} {writes}")
    ok = summary["sandboxed"] and "/api/products" in paths and writes == "writes=0"
    return 0 if ok else 1


def _run_line(
    image_id: str, job_dir: Path, seccomp: bool, *, profile: str = "browser", job_id: str = JOB_ID
) -> list[str]:
    env = {"BROKER_BROWSER_IMAGE": image_id, "BROKER_BROWSER_NETWORK": NET,
           "BROKER_BROWSER_SECCOMP": str(HERE.parent / "scanner-broker" / "seccomp" / "chromium.json")}  # fmt: skip
    argv = build_run_argv(default_profiles(env)[profile], job_id=job_id, mount=["-v", f"{job_dir}:/job:rw"], args=["/job"],
                          require_digest=True)  # fmt: skip
    return argv if seccomp else [a for a in argv if not a.startswith("--security-opt=seccomp=")]


def main(image: str, *, seccomp: bool) -> int:
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image)
    # Under the home folder: some Docker VMs share nothing else with the host.
    work = Path(tempfile.mkdtemp(prefix="fkx-spike-", dir=Path.home()))
    job_dir, app_dir = work / "job", work / "app"
    job_dir.mkdir()
    job_dir.chmod(0o777)
    app_dir.mkdir()
    for name in ("login_app.py", "login_pages.py", "spa_app.py"):
        shutil.copy(HERE / "tests" / name, app_dir / name)
    (app_dir / "serve.py").write_text(_SERVE)
    docker("network", "create", "--internal", NET)
    try:
        docker("run", "-d", "--name", APP, "--network", NET, "--network-alias", "app.test",
               "-v", f"{app_dir}:/app:ro", "--entrypoint", "python", image, "/app/serve.py")  # fmt: skip
        address = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", APP)
        (job_dir / "job.json").write_text(json.dumps(_job(address)))
        (job_dir / "job.json").chmod(0o666)
        done = subprocess.run(_run_line(image_id, job_dir, seccomp), capture_output=True, text=True,
                              timeout=300, check=False)  # fmt: skip
        print(f"exit={done.returncode} {done.stdout.strip()} {done.stderr.strip()[-600:]}")
        result_file = job_dir / "result.json"
        if not result_file.is_file():
            print("no result file")
            return 1
        result = json.loads(result_file.read_text())
        print(json.dumps({k: result[k] for k in ("outcome", "sandboxed", "final_url", "blocked_hosts")}))
        print(f"headers captured: {sorted(result['headers'])}; job.json left: {(job_dir / 'job.json').exists()}")
        if result["outcome"] != "ok" or not result["sandboxed"]:
            return 1
        return _crawl(image_id, work / "crawl", address)
    finally:
        docker("rm", "-f", APP, check=False)
        docker("network", "rm", NET, check=False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], seccomp="--without-seccomp" not in sys.argv))
