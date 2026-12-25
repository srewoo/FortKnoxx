"""DNS settings are off by default and refused loudly when they cannot work."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import make_settings
from fortknoxx_oob.app import create_app
from fortknoxx_oob.config import Settings

SRC = Path(__file__).resolve().parents[1] / "src"
ENABLED = {
    "FORTKNOXX_OOB_DNS_ENABLED": "1",
    "FORTKNOXX_OOB_DNS_ANSWER_IP": "203.0.113.7",
    "FORTKNOXX_OOB_DOMAIN": "oob.example.com",
}


def test_should_leave_dns_off_by_default():
    settings = Settings.from_env({})
    assert settings.dns_enabled is False
    assert (settings.dns_port, settings.dns_ttl, settings.dns_answer_ip) == (10053, 60, None)


def test_should_read_dns_settings_from_the_environment():
    settings = Settings.from_env({**ENABLED, "FORTKNOXX_OOB_DNS_PORT": "5353", "FORTKNOXX_OOB_DNS_TTL": "5"})
    assert settings.dns_enabled is True
    assert (settings.dns_answer_ip, settings.dns_port, settings.dns_ttl) == ("203.0.113.7", 5353, 5)


@pytest.mark.parametrize(
    "override, message",
    [
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": ""}, "FORTKNOXX_OOB_DNS_ANSWER_IP"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "oob.example.com"}, "IP address"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "0.0.0.0"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "::"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "224.0.0.1"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "255.255.255.255"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "169.254.169.254"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "100.100.100.200"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "fd00:ec2::254"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "fd00:ec2:0::254"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DNS_ANSWER_IP": "::ffff:169.254.169.254"}, "cannot be used"),
        ({"FORTKNOXX_OOB_DOMAIN": ""}, "FORTKNOXX_OOB_DOMAIN"),
        ({"FORTKNOXX_OOB_DOMAIN": "a..b"}, "valid domain"),
        ({"FORTKNOXX_OOB_DOMAIN": "x" * 64 + ".com"}, "valid domain"),
        ({"FORTKNOXX_OOB_DOMAIN": "bücher.example"}, "valid domain"),
        ({"FORTKNOXX_OOB_DNS_PORT": "70000"}, "FORTKNOXX_OOB_DNS_PORT"),
        ({"FORTKNOXX_OOB_DNS_PORT": "0"}, "FORTKNOXX_OOB_DNS_PORT"),
        ({"FORTKNOXX_OOB_DNS_TTL": "-1"}, "FORTKNOXX_OOB_DNS_TTL"),
        ({"FORTKNOXX_OOB_DNS_ENABLED": "maybe"}, "FORTKNOXX_OOB_DNS_ENABLED"),
    ],
)
def test_should_refuse_a_dns_setup_that_cannot_work(override, message):
    with pytest.raises(ValueError, match=message):
        Settings.from_env({**ENABLED, **override})


def test_should_not_open_a_dns_port_unless_enabled():
    from dns_support import LOOPBACK, free_port

    port = free_port()
    app = create_app(make_settings(dns_port=port, host=LOOPBACK))
    with TestClient(app), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((LOOPBACK, port))  # still free


@pytest.mark.parametrize("kind", [socket.SOCK_DGRAM, socket.SOCK_STREAM], ids=["udp", "tcp"])
def test_should_exit_with_an_error_when_the_dns_port_is_taken(kind):
    """A server that runs without the listener it was asked for would hide every DNS hit."""
    from dns_support import LOOPBACK, free_port

    port = free_port()
    with socket.socket(socket.AF_INET, kind) as taken:
        taken.bind((LOOPBACK, port))
        if kind == socket.SOCK_STREAM:
            taken.listen()
        env = {
            **os.environ, **ENABLED, "PYTHONPATH": str(SRC), "FORTKNOXX_OOB_TOKENS": "t",
            "FORTKNOXX_OOB_HOST": LOOPBACK, "FORTKNOXX_OOB_PORT": str(free_port()),
            "FORTKNOXX_OOB_DNS_PORT": str(port),
        }
        done = subprocess.run(
            [sys.executable, "-m", "fortknoxx_oob"], env=env, capture_output=True, text=True, timeout=30
        )
    assert done.returncode != 0
    assert "address already in use" in (done.stdout + done.stderr).lower()


def test_should_warn_in_the_structured_log_when_the_answer_address_is_private():
    code = (
        "from fortknoxx_oob.config import Settings\n"
        "Settings.from_env({'FORTKNOXX_OOB_DNS_ENABLED': '1', 'FORTKNOXX_OOB_DOMAIN': 'oob.test',"
        " 'FORTKNOXX_OOB_DNS_ANSWER_IP': '10.0.0.5', 'FORTKNOXX_OOB_PUBLIC_BASE': 'http://10.0.0.5:8080'})\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(SRC)},
        capture_output=True, text=True, timeout=30, check=True,
    )
    entry = json.loads(done.stdout.strip())  # fails on a bare, unformatted line
    assert (entry["level"], entry["message"]) == ("warning", "dns_answer_ip_not_public")
    assert "only targets on this network" in entry["note"]
