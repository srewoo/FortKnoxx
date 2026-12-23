"""ZAP is sent to the right addresses, and kept away from the wrong ones."""

from __future__ import annotations


def test_should_point_a_repository_spec_at_the_target(tmp_path):
    import json

    from services.api_specs import retargeted, spec_file

    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "openapi.yml").write_text(
        "openapi: 3.0.1\nservers:\n  - url: https://prod.example.com/v2\npaths:\n  /users/{name}:\n    get: {}\n"
    )
    (tmp_path / "swagger.json").write_text(
        json.dumps({"swagger": "2.0", "host": "prod", "basePath": "/api", "paths": {}})
    )
    found = spec_file(str(tmp_path))
    assert found and spec_file(None) is None
    v3 = json.loads(retargeted(str(tmp_path / "docs" / "openapi.yml"), "http://staging:5000/ignored"))
    assert v3["servers"] == [{"url": "http://staging:5000/v2"}] and "/users/{name}" in v3["paths"]
    v2 = json.loads(retargeted(str(tmp_path / "swagger.json"), "http://staging:5000"))
    assert (v2["host"], v2["schemes"], v2["basePath"]) == ("staging:5000", ["http"], "/api")
    (tmp_path / "notes.txt").write_text("hello")
    assert retargeted(str(tmp_path / "notes.txt"), "http://staging:5000") is None


def test_should_keep_zap_away_from_addresses_that_wipe_the_application(monkeypatch):
    import asyncio
    import re

    from scanners import zap_dast_scanner
    from scanners.zap.automation import _context_dict

    seen = {}

    async def capture(self, config):
        seen["config"] = config
        return []

    monkeypatch.setattr(zap_dast_scanner.ZAPDastScanner, "scan_with_config", capture)
    asyncio.run(zap_dast_scanner.ZAPDastScanner().scan_target("http://t", scan_type="full"))
    excluded = [re.compile(p) for p in _context_dict("http://t", None, seen["config"].spider)["excludePaths"]]

    def skipped(url: str) -> bool:
        return any(p.match(url) for p in excluded)

    assert skipped("http://t/createdb") and skipped("http://t/admin/reset?x=1") and skipped("http://t/logout")
    assert not skipped("http://t/users/v1") and not skipped("http://t/password-reset-policy")


def test_should_rewrite_a_fetched_spec_and_refuse_one_from_another_host(monkeypatch):
    import asyncio
    import json

    import httpx

    from scanners.zap import openapi_discovery

    spec = "openapi: 3.0.0\nservers:\n  - url: /v1\npaths:\n  /users: {get: {}}\n"
    real = httpx.AsyncClient

    def client(**kw):
        return real(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=spec)), **kw)

    monkeypatch.setattr(openapi_discovery.httpx, "AsyncClient", client)
    out = asyncio.run(openapi_discovery.fetch_retargeted("http://app:5000/openapi.json", "http://app:5000"))
    assert json.loads(out)["servers"] == [{"url": "http://app:5000/v1"}]
    assert (
        asyncio.run(openapi_discovery.fetch_retargeted("http://other/openapi.json", "http://app:5000"))
        is None
    )
    assert asyncio.run(openapi_discovery.fetch_retargeted(None, "http://app:5000")) is None


def test_should_refuse_a_description_that_expands_without_end():
    from services.api_specs import retarget_text

    levels = "\n".join(f"l{i}: &l{i} [{', '.join(f'*l{i - 1}' for _ in range(9))}]" for i in range(1, 9))
    bomb = f'openapi: 3.0.0\nl0: &l0 ["x"]\n{levels}\npaths:\n  /a: {{get: {{x: *l8}}}}\n'
    assert len(bomb) < 1000 and retarget_text(bomb, "http://app:5000") is None


def test_should_drop_wiping_addresses_and_nested_servers_from_a_description():
    import json

    from services.api_specs import retarget_text

    spec = (
        "openapi: 3.0.0\npaths:\n  /createdb: {get: {}}\n  /users:\n    servers: [{url: 'http://other'}]\n"
        "    get: {servers: [{url: 'http://other'}], summary: list}\n"
    )
    out = json.loads(retarget_text(spec, "http://app:5000"))
    assert list(out["paths"]) == ["/users"] and "other" not in json.dumps(out)
