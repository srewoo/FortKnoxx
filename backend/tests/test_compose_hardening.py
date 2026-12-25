"""Guards the container trust boundary in docker-compose.yml and the backend image.

The backend is internet-facing. If it can reach the Docker socket, any RCE
in it (or in a parser it runs on scanned code) is root on the host. Only
apps/scanner-broker may hold the socket, and it may only run digest-pinned
images with a fixed sandbox. These tests fail if that regresses.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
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


# ── Datastores ─────────────────────────────────────────────────────────────
DATASTORE_PORTS = {"27017", "6379"}
LOOPBACK = {"127.0.0.1", "::1"}
CREDENTIAL_VARS = ("MONGO_ROOT_USERNAME", "MONGO_ROOT_PASSWORD")


def _published(port: object) -> tuple[str, str]:
    """(host address, container port) of one compose port entry, either syntax."""
    if isinstance(port, dict):
        return str(port.get("host_ip", "")), str(port.get("target", ""))
    spec = str(port).split("/")[0]
    head, _, target = spec.rpartition(":")
    host = head.rpartition(":")[0].strip("[]")
    return host, target


def _covers_a_datastore(target: str) -> bool:
    """``target`` is one port or a ``first-last`` range."""
    first, _, last = target.partition("-")
    return any(int(first) <= int(p) <= int(last or first) for p in DATASTORE_PORTS)


def test_no_datastore_port_is_reachable_from_other_machines(services):
    for name, svc in services.items():
        for port in svc.get("ports") or []:
            host, target = _published(port)
            assert host in LOOPBACK or not _covers_a_datastore(target), f"{name} publishes {port}"


def test_mongo_publishes_no_port(services):
    assert "ports" not in services["mongo"]


def test_mongo_requires_authentication_with_no_default_credentials(services):
    env = services["mongo"]["environment"]
    for key, var in zip(("MONGO_INITDB_ROOT_USERNAME", "MONGO_INITDB_ROOT_PASSWORD"),
                        CREDENTIAL_VARS, strict=True):
        assert re.fullmatch(rf"\$\{{{var}:\?[^}}]+\}}", env[key]), env[key]
    for key in ("command", "entrypoint"):
        value = services["mongo"].get(key) or []
        value = value if isinstance(value, str) else " ".join(value)
        assert "noauth" not in value.lower()


@pytest.mark.parametrize("name", ["backend", "scan-worker"])
def test_the_app_logs_in_to_mongo(services, name):
    url = services[name]["environment"]["MONGO_URL"]
    assert re.match(r"mongodb://\$\{MONGO_ROOT_USERNAME[^}]*\}:\$\{MONGO_ROOT_PASSWORD[^}]*\}@mongo:27017/", url)
    assert "authSource=admin" in url


def test_there_is_no_redis_anywhere_in_the_stack():
    """The application never imports it: an extra open datastore for nothing."""
    files = ["docker-compose.yml", "env.sample", "backend/.env.sample", "Makefile",
             "start_servers.sh", "backend/requirements-base.txt", "backend/requirements.txt",
             *(str(p.relative_to(REPO)) for p in (REPO / "deployments").rglob("*.yaml"))]
    offenders = [f for f in files if "redis" in (REPO / f).read_text().lower()]
    assert offenders == []


def _nodes(value: object):
    yield value
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else []
    for child in children:
        yield from _nodes(child)


def test_kubernetes_manifests_expose_no_datastore():
    manifests = list((REPO / "deployments" / "kubernetes").glob("*.yaml"))
    assert manifests
    for path in manifests:
        for doc in yaml.safe_load_all(path.read_text()):
            for node in _nodes(doc):
                if not isinstance(node, dict):
                    continue
                if node.get("kind") == "Service" and node.get("spec", {}).get("type") in ("NodePort", "LoadBalancer"):
                    ports = {str(p.get("port")) for p in node["spec"].get("ports", [])}
                    assert not ports & DATASTORE_PORTS, path.name
                assert str(node.get("hostPort")) not in DATASTORE_PORTS, path.name
                if node.get("name") == "MONGO_URL" and "value" in node:
                    assert "@" in node["value"], path.name


@pytest.mark.skipif(not shutil.which("docker"), reason="docker CLI not installed")
@pytest.mark.parametrize("missing", CREDENTIAL_VARS)
def test_compose_refuses_to_start_without_database_credentials(missing):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MONGO_", "FORTKNOXX_"))}
    env |= {name: "x" for name in (*CREDENTIAL_VARS, "FORTKNOXX_SCANNER_BROKER_TOKEN",
                                   "FORTKNOXX_SCANNER_BROKER_TOKEN_HASH") if name != missing}
    run = subprocess.run(
        ["docker", "compose", "--env-file", os.devnull, "-f", str(COMPOSE), "config", "-q"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert run.returncode != 0
    assert missing in run.stderr


def test_env_sample_ships_no_database_password():
    lines = (REPO / "env.sample").read_text().splitlines()
    assert "MONGO_ROOT_PASSWORD=" in lines
    assert "MONGO_ROOT_USERNAME=fortknoxx" in lines


# ── Frontend web server ────────────────────────────────────────────────────
def test_nginx_sends_security_headers():
    conf = (REPO / "frontend" / "nginx.conf").read_text()
    for header in ("X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
                   "Strict-Transport-Security", "Content-Security-Policy"):
        assert re.search(rf"add_header {header} .+ always;", conf), header
    csp = re.search(r'add_header Content-Security-Policy "([^"]+)"', conf).group(1)
    assert "frame-ancestors 'none'" in csp and "script-src 'self';" in csp
    assert "connect-src 'self' __API_ORIGIN__" in csp
    assert "server_tokens off;" in conf


def test_frontend_image_matches_its_content_security_policy():
    dockerfile = (REPO / "frontend" / "Dockerfile").read_text()
    # CRA inlines its runtime chunk by default, which "script-src 'self'" blocks.
    assert "INLINE_RUNTIME_CHUNK=false" in dockerfile
    assert "s#__API_ORIGIN__#" in dockerfile
