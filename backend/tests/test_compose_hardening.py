"""Guards the container trust boundary in docker-compose.yml and the backend image.

The backend is internet-facing. If it can reach the Docker socket, any RCE
in it (or in a parser it runs on scanned code) is root on the host. Only
apps/scanner-broker may hold the socket, and it may only run digest-pinned
images with a fixed sandbox. These tests fail if that regresses.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "docker-compose.yml"
SOCKET = "/var/run/docker.sock"
SOCKET_ALLOWED = {"scanner-broker"}


@pytest.fixture(scope="module")
def services() -> dict:
    return yaml.safe_load(COMPOSE.read_text())["services"]


def _volumes(svc: dict) -> list[str]:
    out = []
    for v in svc.get("volumes") or []:
        out.append(v if isinstance(v, str) else f"{v.get('source', '')}:{v.get('target', '')}")
    return out


def test_only_the_broker_mounts_the_docker_socket(services):
    holders = {name for name, svc in services.items() if any(SOCKET in v for v in _volumes(svc))}
    assert holders == SOCKET_ALLOWED


def test_no_service_is_privileged_or_shares_host_namespaces(services):
    for name, svc in services.items():
        assert not svc.get("privileged"), name
        for key in ("pid", "ipc", "network_mode", "userns_mode"):
            assert svc.get(key) != "host", f"{name}: {key}=host"


@pytest.mark.parametrize("name", ["backend", "scan-worker", "scanner-broker"])
def test_backend_and_broker_are_hardened(services, name):
    svc = services[name]
    assert svc.get("read_only") is True
    assert "ALL" in (svc.get("cap_drop") or [])
    assert not svc.get("cap_add")
    assert "no-new-privileges:true" in (svc.get("security_opt") or [])
    assert svc.get("pids_limit")


def test_backend_runs_as_non_root(services):
    assert str(services["backend"].get("user", "")).split(":")[0] not in ("", "0", "root")


def test_broker_is_unreachable_from_outside(services):
    broker = services["scanner-broker"]
    assert not broker.get("ports"), "the broker must not publish a host port"
    compose = yaml.safe_load(COMPOSE.read_text())
    for net in broker.get("networks") or []:
        assert compose["networks"][net].get("internal") is True, f"broker network {net} must be internal"


def test_broker_requires_digest_pinned_images(services):
    env = services["scanner-broker"]["environment"]
    assert str(env.get("BROKER_REQUIRE_DIGEST")) == "1"


def test_backend_image_ships_no_docker_cli():
    dockerfile = (REPO / "backend" / "Dockerfile").read_text()
    install_lines = [ln for ln in dockerfile.splitlines() if "apt-get install" in ln or ln.strip().endswith("\\")]
    assert not any("docker" in ln for ln in install_lines if not ln.lstrip().startswith("#"))


def test_no_python_code_mounts_the_socket():
    offenders = []
    for path in (REPO / "backend").rglob("*.py"):
        if any(part in {"venv", ".tools", "tests", "node_modules"} for part in path.parts):
            continue
        if SOCKET in path.read_text(errors="ignore"):
            offenders.append(str(path.relative_to(REPO)))
    assert offenders == []
