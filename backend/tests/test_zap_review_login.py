"""A run is not called authenticated when ZAP may never have sent the login."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from engines.api_testing.scan_support import run_status
from scanners.zap import AuthConfig, FormAuthConfig
from scanners.zap_dast_scanner import _coerce_auth
from tests.zap_support import Broker, config, scanner

NO_SITE = json.dumps({"site": []})


def _failure(line: str) -> str:
    return f"Automation plan failures:\n\t{line}\n"


def _accepting(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200 if request.headers.get("authorization") == "Bearer good" else 401)


def _result(monkeypatch, tmp_path, auth, **broker):
    zap = scanner(monkeypatch, Broker(tmp_path, **broker), _accepting)
    asyncio.run(zap.scan_with_config(config(auth=auth)))
    return run_status(zap)


@pytest.mark.parametrize("broker", [
    {"returncode": 1, "stdout": _failure("Job replacer failed: unable to add rule")},
    {"returncode": 1, "stdout": _failure("Job context failed: bad include path")},
    {"returncode": 1, "stdout": "something else"},
    {"returncode": 0, "body": NO_SITE},
    {"returncode": 1, "body": NO_SITE},
])  # fmt: skip
def test_a_login_zap_may_not_have_sent_is_unverified(monkeypatch, tmp_path, broker):
    result = _result(monkeypatch, tmp_path, _coerce_auth({"bearer_token": "good"}), **broker)
    assert (result["status"], result["auth_state"]) == ("partial", "unverified")


def test_a_failure_of_an_unrelated_job_leaves_the_login_confirmed(monkeypatch, tmp_path):
    result = _result(
        monkeypatch, tmp_path, _coerce_auth({"bearer_token": "good"}), returncode=1,
        stdout=_failure("Job openapi failed to access the API description"),
    )  # fmt: skip
    assert (result["status"], result["auth_state"]) == ("partial", "authenticated")


@pytest.mark.parametrize("broker", [
    {"returncode": 3, "body": "<none>"},
    {"returncode": 0, "body": NO_SITE},
])  # fmt: skip
def test_a_form_login_is_not_said_to_have_happened_when_the_run_did_not(monkeypatch, tmp_path, broker):
    form = FormAuthConfig(login_url="http://app.test/login", login_request_body="u={%username%}",
                          username="user1", password="passw0rd")  # fmt: skip
    result = _result(monkeypatch, tmp_path, AuthConfig(form=form), **broker)
    said = " ".join([result.get("error", ""), *result.get("warnings", [])])
    assert "ZAP signed in" not in said and "could not be confirmed" in said
    assert result["auth_state"] == "unverified"


def _sites(*names: str) -> str:
    # ``@name`` as ZAP's traditional-json report writes it: scheme://host[:port].
    return json.dumps({"site": [{"@name": name, "alerts": []} for name in names]})


@pytest.mark.parametrize("name", [
    "http://other.example",
    "http://app.test.evil.example",
    "http://app.test:8080",
    "https://app.test",
    "",
])  # fmt: skip
def test_a_report_that_lists_only_other_sites_does_not_show_the_target_was_reached(
    monkeypatch, tmp_path, name
):
    result = _result(monkeypatch, tmp_path, _coerce_auth({"bearer_token": "good"}), body=_sites(name))
    assert (result["status"], result["auth_state"]) == ("partial", "unverified")


@pytest.mark.parametrize("name", ["http://app.test", "http://APP.test:80"])
def test_the_target_listed_among_other_sites_counts_as_reached(monkeypatch, tmp_path, name):
    result = _result(
        monkeypatch, tmp_path, _coerce_auth({"bearer_token": "good"}),
        body=_sites("http://other.example", name),
    )  # fmt: skip
    assert (result["status"], result["auth_state"]) == ("completed", "authenticated")


@pytest.mark.parametrize("line", [
    "Job replacer unrecognised parameter",
    "Job authentication could not be verified",
])  # fmt: skip
def test_a_warning_about_the_login_setup_leaves_the_login_unverified(monkeypatch, tmp_path, line):
    result = _result(
        monkeypatch, tmp_path, _coerce_auth({"bearer_token": "good"}), returncode=2,
        stdout=f"Automation plan warnings:\n\t{line}\n",
    )  # fmt: skip
    assert (result["status"], result["auth_state"]) == ("partial", "unverified")


def test_a_warning_from_an_unrelated_job_leaves_the_login_confirmed(monkeypatch, tmp_path):
    result = _result(
        monkeypatch, tmp_path, _coerce_auth({"bearer_token": "good"}), returncode=2,
        stdout="Automation plan warnings:\n\tJob requestor expected 200 from http://app.test/api/users\n",
    )  # fmt: skip
    assert (result["status"], result["auth_state"]) == ("completed", "authenticated")
