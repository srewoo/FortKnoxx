"""Both processes check the database login, and upgraded installs can get one."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from pymongo.errors import OperationFailure

from api import lifespan
from services import scan_worker

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "mongo_enable_auth.sh"
UP = "docker compose up -d --build --remove-orphans"


class _ClosedDb:
    async def list_collection_names(self) -> list[str]:
        raise OperationFailure("command listCollections requires authentication", code=13)


async def _must_not_bind(*_args) -> None:
    raise AssertionError("services were bound to a database that refused the login")


def test_the_api_stops_when_the_database_refuses_the_login(monkeypatch):
    monkeypatch.setattr(lifespan, "bind_services", _must_not_bind)

    async def start() -> None:
        async with lifespan.build_lifespan(None, _ClosedDb())(None):
            pass

    with pytest.raises(SystemExit):
        asyncio.run(start())


def test_the_scan_worker_stops_when_the_database_refuses_the_login(monkeypatch):
    monkeypatch.setattr(lifespan, "create_mongo", lambda: (None, _ClosedDb()))
    monkeypatch.setattr(lifespan, "bind_services", _must_not_bind)
    with pytest.raises(SystemExit):
        asyncio.run(scan_worker._main())


def _run_script(tmp_path: Path) -> list[list[str]]:
    """Run the upgrade script against a ``docker`` that only records its arguments."""
    log = tmp_path / "calls"
    stub = tmp_path / "docker"
    stub.write_text(f'#!/usr/bin/env bash\nprintf "%s\\0" "$@" >> "{log}"\nprintf "\\036" >> "{log}"\n')
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    subprocess.run(["bash", str(SCRIPT)], env=env, check=True, timeout=60)
    return [call.split("\0")[:-1] for call in log.read_text().split("\036") if call]


def test_the_upgrade_script_stops_writers_before_touching_the_database(tmp_path):
    steps = [next(a for a in call if a in ("stop", "up", "exec")) for call in _run_script(tmp_path)]
    assert steps == ["stop", "up", "exec"]


# A stand-in for mongosh's `db`: just the calls the script's JavaScript makes.
_FAKE_MONGOSH = """
const state = JSON.parse(process.argv[1]);
const users = new Map(state.users);
const fail = (code) => { const e = new Error("refused"); e.code = code; throw e; };
const db = {
  auth: (u, p) => { if (users.get(u) !== p) fail(18); },
  createUser: ({ user, pwd }) => { if (users.size) fail(13); users.set(user, pwd); },
};
const print = (text) => process.stdout.write(text + "\\n");
const quit = (code) => process.exit(code);
process.env.MONGO_INITDB_ROOT_USERNAME = "fortknoxx";
process.env.MONGO_INITDB_ROOT_PASSWORD = "abc123";
eval(process.argv[2]);
"""


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize(
    ("users", "code", "says"),
    [
        ([], 0, UP),
        ([["fortknoxx", "abc123"]], 0, "Nothing to do"),
        ([["fortknoxx", "another"]], 1, "Nothing was changed"),
    ],
    ids=["no-users-yet", "already-done", "wrong-password"],
)
def test_the_upgrade_script_in_each_state_of_the_database(tmp_path, users, code, says):
    javascript = _run_script(tmp_path)[-1][-1]
    run = subprocess.run(
        ["node", "-e", _FAKE_MONGOSH, json.dumps({"users": users}), javascript],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert (run.returncode, says in run.stdout) == (code, True), run.stdout + run.stderr


def test_make_up_removes_containers_of_dropped_services():
    """The old Redis container would otherwise stay up, open on port 6379."""
    recipe = (REPO / "Makefile").read_text().split("\nup:\n")[1].splitlines()[0]
    assert "--remove-orphans" in recipe


def test_nothing_points_a_local_backend_at_the_closed_compose_database():
    for name in ("install_all_scanners.sh", "start_servers.sh", "README.md"):
        assert "docker compose up mongo" not in (REPO / name).read_text(), name


def test_the_api_docs_guide_says_how_to_turn_the_docs_on():
    assert "FORTKNOXX_API_DOCS=true" in (REPO / "docs" / "api" / "README.md").read_text()
