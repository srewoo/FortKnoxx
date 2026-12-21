"""Lint for packaged defensive skills, plus the MCP surface that serves them."""

from __future__ import annotations

import re

import pytest
from mcp.types import CallToolRequest, CallToolRequestParams, ListResourcesRequest, ReadResourceRequest

from fortknoxx_mcp import skills
from fortknoxx_mcp.config import Settings
from fortknoxx_mcp.server import build_server

REQUIRED = ["Quick workflow", "Checklist", "Defender view", "Remediation", "Notes for retest"]
EXPECTED = {
    "fortknoxx-authz-review",
    "fortknoxx-jwt-review",
    "fortknoxx-ci-workflow-review",
    "fortknoxx-llm-tool-safety",
}
DIRS = sorted(p.parent for p in skills.SKILLS_DIR.glob("*/SKILL.md"))


def _settings() -> Settings:
    return Settings(api_base="http://api.test", pat="pat-123", request_timeout_s=5.0, log_level="INFO")


def _sections(text: str) -> list[tuple[str, str]]:
    parts = re.split(r"^## (.+)$", text, flags=re.M)
    return list(zip(parts[1::2], parts[2::2], strict=True))


def test_expected_skills_are_packaged():
    assert {d.name for d in DIRS} == EXPECTED


@pytest.mark.parametrize("folder", DIRS, ids=lambda p: p.name)
def test_skill_passes_lint(folder):
    text = (folder / "SKILL.md").read_text(encoding="utf-8")
    meta, body = skills.parse_frontmatter(text)
    assert meta["name"] == folder.name
    desc = meta["description"]
    assert isinstance(desc, str) and desc.strip()
    assert len(desc) <= 1024
    ids = meta["rule_ids"]
    assert isinstance(ids, list) and ids and all(isinstance(i, str) and i for i in ids)
    sections = _sections(body)
    assert [h for h, _ in sections] == REQUIRED
    for heading, content in sections:
        assert content.strip(), f"empty section: {heading}"
    assert len(text.splitlines()) <= 300


def test_skills_for_rule_exact_wildcard_and_prefix():
    assert skills.skills_for_rule("FKX-GHA-004") == ["fortknoxx-ci-workflow-review"]
    assert skills.skills_for_rule("FKX-MCP-TOOL-POISONING") == ["fortknoxx-llm-tool-safety"]
    assert skills.skills_for_rule("FK-BL007") == ["fortknoxx-authz-review"]
    assert skills.skills_for_rule("FK-AB") == ["fortknoxx-jwt-review"]
    assert skills.skills_for_rule("fortknoxx-jwt-unpinned-alg-jose") == ["fortknoxx-jwt-review"]
    assert skills.skills_for_rule("CWE-639") == ["fortknoxx-authz-review"]
    assert skills.skills_for_rule("NOPE-1") == []
    assert skills.skills_for_rule("") == []


def test_get_skill_returns_markdown_and_rejects_unknown():
    assert skills.get_skill("fortknoxx-jwt-review").startswith("---\nname: fortknoxx-jwt-review")
    with pytest.raises(KeyError):
        skills.get_skill("nope")


@pytest.mark.asyncio
async def test_resources_listed_and_readable_via_server():
    server, api = build_server(_settings())
    request = ListResourcesRequest(method="resources/list")
    listed = await server.request_handlers[ListResourcesRequest](request)
    uris = {str(r.uri) for r in listed.root.resources}
    assert {f"fortknoxx://skills/{n}" for n in EXPECTED} <= uris
    req = ReadResourceRequest(
        method="resources/read", params={"uri": "fortknoxx://skills/fortknoxx-authz-review"}
    )
    res = await server.request_handlers[ReadResourceRequest](req)
    assert "## Notes for retest" in res.root.contents[0].text
    await api.aclose()


@pytest.mark.asyncio
async def test_tools_registered_and_callable_via_server():
    server, api = build_server(_settings())

    async def call(name, args):
        req = CallToolRequest(method="tools/call", params=CallToolRequestParams(name=name, arguments=args))
        return (await server.request_handlers[CallToolRequest](req)).root.content[0].text

    assert "## Checklist" in await call("fortknoxx.get_skill", {"name": "fortknoxx-ci-workflow-review"})
    out = await call("fortknoxx.skills_for_rule", {"rule_id": "FKX-GHA-004"})
    assert "fortknoxx-ci-workflow-review" in out
    assert "failed" in await call("fortknoxx.get_skill", {"name": "missing"})
    await api.aclose()
