"""No external tool gets the server's secrets, and none blocks the event loop."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from utils.scanner_env import cloud_env, scanner_env

BACKEND = Path(__file__).resolve().parents[1]
_RUN = {
    "subprocess.run",
    "subprocess.check_output",
    "subprocess.check_call",
    "subprocess.Popen",
    "subprocess.call",
    "scanner_proc.run",  # builds the environment itself (utils/scanner_env.py)
}
_AIO = ("create_subprocess_exec", "create_subprocess_shell")


def _launches():
    """(place, call, directly inside ``async def``) for every external program the backend starts."""
    for folder in ("scanners", "engines", "services", "utils", "analysis"):
        for path in sorted((BACKEND / folder).rglob("*.py")):
            stack = [(ast.parse(path.read_text()), False)]
            while stack:
                node, is_async = stack.pop()
                for child in ast.iter_child_nodes(node):
                    inside = is_async
                    if isinstance(child, ast.AsyncFunctionDef):
                        inside = True
                    elif isinstance(child, ast.FunctionDef | ast.Lambda):
                        inside = False
                    if isinstance(child, ast.Call):
                        name = ast.unparse(child.func)
                        threaded = name == "asyncio.to_thread" and ast.unparse(child.args[0]) in _RUN
                        if name in _RUN or threaded or name.endswith(_AIO):
                            yield (
                                f"{path.relative_to(BACKEND)}:{child.lineno}",
                                child,
                                inside and name in _RUN,
                            )
                    stack.append((child, inside))


LAUNCHES = list(_launches())


def test_every_tool_gets_an_explicit_environment():
    assert len(LAUNCHES) > 50
    direct = [
        (place, call) for place, call, _ in LAUNCHES if "scanner_proc" not in ast.unparse(call)
    ]  # the launcher and the few git calls outside it
    assert [p for p, call in direct if not any(k.arg in ("env", None) for k in call.keywords)] == []
    # Only scanner_env and cloud_env decide what is passed on.
    offenders = [
        str(path.relative_to(BACKEND))
        for folder in ("scanners", "engines")
        for path in (BACKEND / folder).rglob("*.py")
        if "**os.environ" in path.read_text() or "os.environ.copy" in path.read_text()
    ]
    assert offenders == []


def test_no_tool_blocks_the_event_loop():
    """A blocked loop can't renew the scan's lease, nor answer anybody else."""
    assert [place for place, _, is_blocking in LAUNCHES if is_blocking] == []


SECRETS = ("ENCRYPTION_MASTER_KEY", "JWT_SECRET_KEY", "OPENAI_API_KEY", "MONGO_URL", "FORTKNOXX_API_TOKENS",
           "GITHUB_TOKEN", "SEMGREP_APP_TOKEN", "NPM_CONFIG__AUTHTOKEN", "SSH_AUTH_SOCK")  # fmt: skip


@pytest.mark.parametrize("name", [*SECRETS, "AWS_SECRET_ACCESS_KEY"])
def test_secrets_stay_here(monkeypatch, name):
    monkeypatch.setenv(name, "s3cret")
    assert "s3cret" not in scanner_env().values()


def test_what_tools_need_is_passed_on(monkeypatch):
    monkeypatch.setenv("https_proxy", "http://proxy:3128")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "s3cret")
    assert {"PATH", "HOME", "https_proxy"} <= scanner_env().keys()
    assert scanner_env(SNYK_TOKEN="t")["SNYK_TOKEN"] == "t"
    assert cloud_env()["AWS_SECRET_ACCESS_KEY"] == "s3cret"


@pytest.mark.parametrize("name", SECRETS)
def test_cloud_tools_get_only_cloud_credentials(monkeypatch, name):
    monkeypatch.setenv(name, "s3cret")
    assert "s3cret" not in cloud_env().values()
