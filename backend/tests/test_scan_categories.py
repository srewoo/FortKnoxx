"""Category-scoped scans (backs MCP scan_secrets / scan_dependencies / scan_iac / scan_container)."""

from __future__ import annotations

import pytest

from services.scan_categories import UnknownCategoryError, apply_categories, parse_categories, required_for
from settings.models import ScannerSettings


def test_should_parse_dedupe_and_reject_unknown_categories():
    assert parse_categories("Secrets, iac,secrets") == ("iac", "secrets")
    assert parse_categories(None) == ()
    with pytest.raises(UnknownCategoryError):
        parse_categories("secrets,exploits")


def test_should_only_keep_scanners_of_requested_category():
    scoped = apply_categories(ScannerSettings(), ["secrets"])
    assert scoped.enable_gitleaks and scoped.enable_trufflehog
    assert not scoped.enable_semgrep and not scoped.enable_trivy and not scoped.enable_checkov


def test_should_never_enable_a_scanner_the_user_disabled():
    settings = ScannerSettings(enable_gitleaks=False)
    assert apply_categories(settings, ["secrets"]).enable_gitleaks is False
    assert settings.enable_semgrep is True  # original untouched


def test_should_require_category_anchor_scanners():
    assert required_for(["secrets", "iac"]) == ("checkov", "gitleaks")
