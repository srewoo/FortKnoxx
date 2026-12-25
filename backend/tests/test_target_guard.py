"""Tests for SIE target & SSRF guardrails (services.target_guard)."""

from __future__ import annotations

import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from services.target_guard import (
    TargetGuardError,
    validate_target_url,
    verify_registered_dast_target,
)


def _fake_resolver(ip: str):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    def _resolve(host: str, port: int, *args, **kwargs):
        return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]

    return _resolve


class TestValidateTargetUrl:
    @pytest.mark.parametrize(
        "bad_url",
        [
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://example.com/file",
            "http://",
            "not-a-url",
        ],
    )
    def test_blocks_non_http_schemes_and_malformed_urls(self, bad_url: str):
        with pytest.raises(TargetGuardError):
            validate_target_url(bad_url)

    @pytest.mark.parametrize(
        "ip",
        [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
        ],
    )
    def test_blocks_metadata_and_loopback_ips(self, ip: str):
        host = f"[{ip}]" if ":" in ip else ip
        with pytest.raises(TargetGuardError):
            validate_target_url(f"http://{host}/api", resolver=_fake_resolver(ip))

    def test_blocks_rfc1918_by_default_and_allows_when_opted_in(self):
        with pytest.raises(TargetGuardError):
            validate_target_url("http://10.0.0.5/api", resolver=_fake_resolver("10.0.0.5"))

        allowed = validate_target_url(
            "http://10.0.0.5/api",
            allow_private=True,
            resolver=_fake_resolver("10.0.0.5"),
        )
        assert allowed == "http://10.0.0.5/api"

    def test_blocks_dns_rebinding_to_private_or_metadata_ip(self):
        def _dual_resolver(host: str, port: int, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
            ]

        with pytest.raises(TargetGuardError, match="blocked"):
            validate_target_url("https://evil.example.com/hook", resolver=_dual_resolver)

    def test_allows_public_https_url(self):
        url = validate_target_url(
            "https://staging.example.com/app",
            resolver=_fake_resolver("93.184.216.34"),
        )
        assert url == "https://staging.example.com/app"


class TestVerifyRegisteredDastTarget:
    @pytest.mark.asyncio
    async def test_rejects_unregistered_repo(self):
        db = SimpleNamespace(repositories=SimpleNamespace(find_one=AsyncMock(return_value=None)))
        with pytest.raises(TargetGuardError, match="not registered"):
            await verify_registered_dast_target(db, "missing-repo", "https://example.com")

    @pytest.mark.asyncio
    async def test_rejects_host_mismatch_against_registered_repo(self):
        repo = {"id": "repo-1", "target_url": "https://staging.example.com"}
        db = SimpleNamespace(repositories=SimpleNamespace(find_one=AsyncMock(return_value=repo)))
        with pytest.raises(TargetGuardError, match="does not match"):
            await verify_registered_dast_target(
                db,
                "repo-1",
                "https://attacker.example.com",
                resolver=_fake_resolver("93.184.216.34"),
            )

    @pytest.mark.asyncio
    async def test_accepts_matching_registered_target(self):
        repo = {"id": "repo-1", "target_url": "https://staging.example.com"}
        db = SimpleNamespace(repositories=SimpleNamespace(find_one=AsyncMock(return_value=repo)))
        found_repo, verified_url = await verify_registered_dast_target(
            db,
            "repo-1",
            "https://staging.example.com/api",
            resolver=_fake_resolver("93.184.216.34"),
        )
        assert found_repo["id"] == "repo-1"
        assert verified_url == "https://staging.example.com/api"


class TestRefusalSaysWhy:
    """A refusal names the kind of address, and whether the private-address setting could ever help."""

    @pytest.mark.parametrize(
        ("address", "kind"),
        [
            ("127.0.0.1", "loopback"),
            ("169.254.169.254", "link-local"),
            ("0.0.0.0", "unspecified"),
            ("224.0.0.1", "multicast"),
        ],
    )
    def test_should_say_an_address_is_never_allowed_even_with_private_addresses_on(self, address, kind):
        with pytest.raises(TargetGuardError) as refused:
            validate_target_url(f"http://{address}/", allow_private=True)
        text = str(refused.value)
        assert kind in text and "never allowed for live tests" in text
        assert "private-address setting does not change this" in text

    def test_should_say_the_same_for_a_name_that_resolves_to_loopback(self):
        with pytest.raises(TargetGuardError) as refused:
            validate_target_url(
                "http://app.internal/", allow_private=True, resolver=_fake_resolver("127.0.0.1")
            )
        assert "loopback" in str(refused.value) and "never allowed for live tests" in str(refused.value)

    def test_should_point_to_the_setting_when_a_private_address_is_refused(self):
        with pytest.raises(TargetGuardError) as refused:
            validate_target_url("http://10.0.0.5/")
        text = str(refused.value)
        assert "private" in text and "never allowed" not in text
        assert "private-address setting" in text

    def test_should_still_allow_a_private_address_when_the_setting_is_on(self):
        assert validate_target_url("http://10.0.0.5/", allow_private=True).startswith("http://10.0.0.5")
