"""ZAP attacks the registered origin and path only, and sends the login to that origin only."""

from __future__ import annotations

import re

import pytest
from pydantic import ValidationError

from api.schemas.live_scans import GuardedDastScanRequest
from scanners.zap import AuthConfig, JwtAuthConfig, ZapScanConfig
from scanners.zap.automation import build_automation_plan

TARGET = "https://app.example.com/api"


def _plan(target: str = TARGET, **kw):
    kw.setdefault("scan_type", "full")
    return build_automation_plan(ZapScanConfig(target_url=target, **kw))


def _in_scope(plan: dict, url: str) -> bool:
    ctx = plan["env"]["contexts"][0]
    return any(re.fullmatch(p, url) for p in ctx["includePaths"]) and not any(
        re.fullmatch(p, url) for p in ctx["excludePaths"]
    )


@pytest.mark.parametrize("url", [
    "https://app.example.com/api", "https://app.example.com/api/users/1", "https://app.example.com/api?q=1",
    "https://app.example.com:443/api/users",
])  # fmt: skip
def test_the_target_and_what_is_under_it_is_in_scope(url):
    assert _in_scope(_plan(), url)


@pytest.mark.parametrize("url", [
    "https://app.example.com.evil.net/", "https://app.example.com.evil.net/api", "https://appXexample.com/api",
    "https://app.example.com/api-internal", "https://app.example.com/apix/1", "https://app.example.com@evil.net/api",
    "https://app.example.com:443@evil.net/api", "https://app.example.com:8443/api", "http://app.example.com/api",
    "https://app.example.com/", "https://evil.net/?u=https://app.example.com/api",
])  # fmt: skip
def test_look_alikes_and_siblings_are_out_of_scope(url):
    plan = _plan()
    assert not _in_scope(plan, url)
    # ZAP also adds everything that starts with a context URL, so the exclusions must refuse it by themselves.
    assert any(re.fullmatch(p, url) for p in plan["env"]["contexts"][0]["excludePaths"])


@pytest.mark.parametrize("target", [
    "https://app.example.com", "https://app.example.com/", "http://10.0.0.5:8080/v1/", "http://[::1]:5000",
])  # fmt: skip
def test_the_scope_works_for_other_target_shapes(target):
    plan = _plan(target)
    base = target.rstrip("/")
    assert _in_scope(plan, base) and _in_scope(plan, base + "/x?y=1")
    assert not _in_scope(plan, base + "0.evil.net/x")


@pytest.mark.parametrize("url", [
    "https://app.example.com.evil.net/x", "https://evil.net/x", "https://app.example.com@evil.net/",
    "http://app.example.com/api", "https://app.example.com:8443/api",
])  # fmt: skip
def test_the_login_is_never_added_to_a_request_for_another_origin(url):
    auth = AuthConfig(jwt=JwtAuthConfig(token="secret"), headers={"X-API-Key": "k"})
    rules = next(j for j in _plan(auth=auth)["jobs"] if j["type"] == "replacer")["rules"]
    assert len(rules) == 2 and all(r["url"] for r in rules)
    assert not any(re.fullmatch(r["url"], url) for r in rules)
    # The whole origin gets it, not only the registered path.
    assert all(re.fullmatch(r["url"], "https://app.example.com/login") for r in rules)


@pytest.mark.parametrize("profile", ["Safe", "read-only", "", "quick", "full", "PASSIVE"])
def test_an_unknown_profile_is_refused_at_the_api(profile):
    with pytest.raises(ValidationError):
        GuardedDastScanRequest(profile=profile)


def test_the_known_profiles_map_to_one_mode_each():
    from scanners.zap.config import scan_type_for_profile

    assert [scan_type_for_profile(p) for p in ("passive", "safe", "active")] == [
        "baseline",
        "baseline",
        "full",
    ]
    assert GuardedDastScanRequest().profile == "safe"
    for bad in ("Safe", "read-only", "", None):
        with pytest.raises(ValueError, match="profile"):
            scan_type_for_profile(bad)


@pytest.mark.parametrize("scan_type", ["", "Full", "safe", "read-only"])
def test_a_plan_is_never_built_for_an_unknown_scan_type(scan_type):
    with pytest.raises(ValueError, match="scan type"):
        _plan(scan_type=scan_type)
