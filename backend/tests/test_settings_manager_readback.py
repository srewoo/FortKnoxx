"""Regression test for SettingsManager.get_scanner_settings() read-back.

Guards a real bug: the read loop ran bool() over EVERY field, including the
non-boolean zap_spider_* tunables (list / int / nullable str). bool([]) -> False
failed list[str] validation, so the whole read raised ValidationError and
silently fell back to ScannerSettings() defaults — meaning no persisted scanner
toggle (e.g. enable_schemathesis) ever stuck. These tests pin the corrected
type-aware coercion.
"""

from __future__ import annotations

import pytest

from settings.manager import SettingsManager
from settings.models import ScannerSettings


@pytest.fixture
def manager_with_store(monkeypatch):
    """A SettingsManager whose get_setting is backed by an in-memory dict."""
    mgr = SettingsManager()
    store: dict[str, object] = {}

    async def fake_get_setting(category, key, default=None):
        return store.get(key, default)

    monkeypatch.setattr(mgr, "get_setting", fake_get_setting)
    return mgr, store


@pytest.mark.asyncio
async def test_default_off_scanner_is_read_back_when_enabled(manager_with_store):
    mgr, store = manager_with_store
    store["enable_schemathesis"] = True   # user turned it on; persisted
    store["enable_garak"] = "true"        # stored as a string by the settings layer

    settings = await mgr.get_scanner_settings()

    assert settings.enable_schemathesis is True
    assert settings.enable_garak is True
    # untouched default-off scanner stays off
    assert settings.enable_prowler is False


@pytest.mark.asyncio
async def test_non_boolean_tunables_survive_read_back(manager_with_store):
    mgr, store = manager_with_store
    store["zap_spider_scope_includes"] = ["^https://app/.*"]
    store["zap_spider_max_depth"] = 7

    settings = await mgr.get_scanner_settings()

    # The read must NOT bool()-coerce these — that was the crash.
    assert settings.zap_spider_scope_includes == ["^https://app/.*"]
    assert settings.zap_spider_max_depth == 7
    assert isinstance(settings, ScannerSettings)


@pytest.mark.asyncio
async def test_extended_scanner_config_fields_round_trip(manager_with_store):
    """The string config inputs for the extended scanners must survive
    read-back (they are non-boolean, so the old bool() coercion would have
    crashed the whole read)."""
    mgr, store = manager_with_store
    store["enable_schemathesis"] = True
    store["schemathesis_base_url"] = "http://localhost:8080"
    store["prowler_provider"] = "gcp"
    store["garak_model_name"] = "gpt-4o-mini"
    store["kube_bench_targets"] = "master,node"

    settings = await mgr.get_scanner_settings()

    assert settings.enable_schemathesis is True
    assert settings.schemathesis_base_url == "http://localhost:8080"
    assert settings.prowler_provider == "gcp"
    assert settings.garak_model_name == "gpt-4o-mini"
    assert settings.kube_bench_targets == "master,node"


@pytest.mark.asyncio
async def test_empty_store_returns_model_defaults(manager_with_store):
    mgr, _ = manager_with_store
    settings = await mgr.get_scanner_settings()
    defaults = ScannerSettings()
    assert settings.enable_semgrep == defaults.enable_semgrep
    assert settings.enable_schemathesis == defaults.enable_schemathesis  # False
    assert settings.zap_spider_scope_includes == defaults.zap_spider_scope_includes
