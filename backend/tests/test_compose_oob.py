"""The callback listener is the one service meant to face scan targets.

It must be opt-in, hardened like the others, on no network with the datastores,
without the Docker socket, and bound to loopback until an operator says otherwise.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "apps" / "oob-server" / "src"))

from fortknoxx_oob.config import Settings  # noqa: E402

_VARIABLE = re.compile(r"\$\{(\w+):-([^}]*)\}")


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load((REPO / "docker-compose.yml").read_text())


def resolve(value: str, env: dict[str, str]) -> str:
    """Compose's ``${NAME:-default}``: the default applies when unset or empty."""
    return _VARIABLE.sub(lambda m: env.get(m[1]) or m[2], value)


def environment(svc: dict, env: dict[str, str]) -> dict[str, str]:
    return {k: resolve(str(v), env) for k, v in svc["environment"].items()}


def test_listener_is_not_started_unless_asked_for(compose):
    assert compose["services"]["oob-server"]["profiles"] == ["oob"]


def test_listener_is_hardened(compose):
    svc = compose["services"]["oob-server"]
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"] and not svc.get("cap_add")
    assert "no-new-privileges:true" in svc["security_opt"]
    assert svc["pids_limit"]
    assert not svc.get("volumes"), "no state and no socket"
    assert not svc.get("privileged") and not svc.get("network_mode")


def test_listener_shares_a_network_with_no_datastore_broker_or_scanner(compose):
    services = compose["services"]
    mine = set(services["oob-server"]["networks"])
    assert mine.isdisjoint({"default", "broker", "scan_targets"})
    neighbours = {
        n for n, s in services.items() if n != "oob-server" and mine & set(s.get("networks") or ["default"])
    }
    assert neighbours == {"backend", "scan-worker"}


def test_backend_reaches_it_over_an_internal_link_and_targets_over_a_routed_one(compose):
    svc = compose["services"]["oob-server"]
    internal = {n for n in svc["networks"] if (compose["networks"][n] or {}).get("internal")}
    assert internal & set(compose["services"]["backend"]["networks"])
    assert set(svc["networks"]) - internal, "published ports need a network with a route out"


def test_ports_are_loopback_only_until_the_operator_opens_them(compose):
    ports = [resolve(p, {}) for p in compose["services"]["oob-server"]["ports"]]
    assert ports == ["127.0.0.1:8080:8080", "127.0.0.1:10053:10053/udp", "127.0.0.1:10053:10053/tcp"]
    opened = {"FORTKNOXX_OOB_BIND": "0.0.0.0", "FORTKNOXX_OOB_DNS_HOST_PORT": "53"}
    assert "0.0.0.0:53:10053/udp" in [resolve(p, opened) for p in compose["services"]["oob-server"]["ports"]]


def test_default_environment_is_a_valid_http_only_server(compose):
    env = environment(compose["services"]["oob-server"], {})
    settings = Settings.from_env(env)
    assert settings.registration_tokens == ()  # it refuses to start until a token is set
    assert settings.dns_enabled is False and settings.domain is None


def test_operator_variables_turn_on_dns(compose):
    operator = {
        "FORTKNOXX_OOB_TOKEN": "t0ken",
        "FORTKNOXX_OOB_PUBLIC_BASE": "https://oob.example.com",
        "FORTKNOXX_OOB_DOMAIN": "oob.example.com",
        "FORTKNOXX_OOB_DNS_ENABLED": "1",
        "FORTKNOXX_OOB_DNS_ANSWER_IP": "203.0.113.7",
    }
    settings = Settings.from_env(environment(compose["services"]["oob-server"], operator))
    assert settings.registration_tokens == ("t0ken",)
    assert settings.public_base == "https://oob.example.com"
    assert (settings.dns_enabled, settings.dns_port, settings.port) == (True, 10053, 8080)


@pytest.mark.parametrize("name", ["backend", "scan-worker"])
def test_scanners_use_it_only_when_configured(compose, name):
    svc = compose["services"][name]
    env = svc["environment"]
    assert resolve(env["FORTKNOXX_OOB_URL"], {}) == ""
    assert resolve(env["FORTKNOXX_OOB_TOKEN"], {}) == ""
    assert "oob_link" in svc["networks"]


def test_image_declares_the_dns_ports():
    dockerfile = (REPO / "apps" / "oob-server" / "Dockerfile").read_text()
    assert "10053/udp" in dockerfile and "10053/tcp" in dockerfile
    assert "USER oob" in dockerfile


def test_no_datastore_publishes_on_every_interface(compose):
    """A shared network is not the only way in: a published port is reachable through the host."""
    ports = [p for name in ("mongo",) for p in compose["services"][name].get("ports", [])]
    assert all(resolve(str(p), {}).startswith("127.0.0.1:") for p in ports), ports


# Fixed inside the container: compose maps host ports and addresses onto them instead.
_FIXED_IN_COMPOSE = {"FORTKNOXX_OOB_HOST", "FORTKNOXX_OOB_PORT", "FORTKNOXX_OOB_DNS_PORT"}


def test_every_setting_the_readme_names_is_passed_through_or_declared_fixed(compose):
    readme = (REPO / "apps" / "oob-server" / "README.md").read_text()
    table = readme.split("## Configuration", 1)[1].split("\n## ", 1)[0]
    named = set(re.findall(r"FORTKNOXX_OOB_[A-Z_]+", table))
    named |= {f"FORTKNOXX_OOB{short}" for short in re.findall(r"`(_[A-Z_]+)`", table)}
    passed = set(compose["services"]["oob-server"]["environment"])
    assert named - passed == _FIXED_IN_COMPOSE
    notes = readme.split("### With docker compose", 1)[1].split("\n### ", 1)[0]
    assert all(f"`{name}`" in notes for name in _FIXED_IN_COMPOSE), "the README must say what compose fixes"


def test_operator_can_change_every_limit_the_readme_names(compose):
    operator = {
        "FORTKNOXX_OOB_DNS_TTL": "5",
        "FORTKNOXX_OOB_IP_RATE_PER_S": "7",
        "FORTKNOXX_OOB_CID_RATE_PER_S": "3",
        "FORTKNOXX_OOB_SESSION_TTL_S": "60",
        "FORTKNOXX_OOB_MAX_SESSION_TTL_S": "120",
        "FORTKNOXX_OOB_INTERACTION_TTL_S": "90",
        "FORTKNOXX_OOB_MAX_SESSIONS": "9",
        "FORTKNOXX_OOB_MAX_INTERACTIONS": "11",
    }
    changed = Settings.from_env(environment(compose["services"]["oob-server"], operator))
    assert (changed.dns_ttl, changed.ip_rate_per_s, changed.cid_rate_per_s) == (5, 7.0, 3.0)
    assert (changed.default_session_ttl_s, changed.max_session_ttl_s, changed.interaction_ttl_s) == (
        60,
        120,
        90,
    )
    assert (changed.max_sessions, changed.max_interactions_per_session) == (9, 11)
    defaults = Settings.from_env(environment(compose["services"]["oob-server"], {}))
    built_in = Settings()
    for name in (
        "dns_ttl",
        "ip_rate_per_s",
        "cid_rate_per_s",
        "default_session_ttl_s",
        "max_session_ttl_s",
        "interaction_ttl_s",
        "max_sessions",
        "max_interactions_per_session",
    ):
        assert getattr(defaults, name) == getattr(built_in, name), name


def test_ci_tests_the_listener():
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    triggers = workflow.get("on") or workflow[True]  # YAML 1.1 reads a bare `on` as a boolean
    assert "apps/oob-server/**" in triggers["pull_request"]["paths"]
    job = workflow["jobs"]["oob-server"]
    assert job["defaults"]["run"]["working-directory"] == "apps/oob-server"
    assert {"ruff check src tests", "pytest -q"} <= {step.get("run") for step in job["steps"]}
