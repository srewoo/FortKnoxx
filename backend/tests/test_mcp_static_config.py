"""MCP static: config checks 003-008."""

from __future__ import annotations

import json

import pytest

from scanners.mcp import scan_mcp_static
from tests.mcp_static_helpers import SECRET, _by, _cfg

# ---------------------------------------------------------------- 003 over-permissioned


@pytest.mark.parametrize("root", ["/", "~", "$HOME", "C:\\"])
def test_003_positive_broad_filesystem_root(tmp_path, root):
    pkg = "@modelcontextprotocol/server-filesystem@1.0.0"
    _cfg(tmp_path, {"files": {"command": "npx", "args": ["-y", pkg, root]}})
    [f] = _by(scan_mcp_static(tmp_path), "FKX-MCP-003")
    assert f["severity"] == "high"


def test_003_positive_shell_and_flags(tmp_path):
    _cfg(tmp_path, {
        "sh": {"command": "uvx", "args": ["mcp-shell==1.0"]},
        "br": {"command": "node", "args": ["b.js", "--no-sandbox", "--allow-write"]},
    })
    titles = [f["title"] for f in _by(scan_mcp_static(tmp_path), "FKX-MCP-003")]
    assert any("shell/exec" in t for t in titles)
    assert any("--no-sandbox" in t for t in titles) and any("--allow-write" in t for t in titles)


def test_003_negative_scoped_filesystem(tmp_path):
    pkg = "@modelcontextprotocol/server-filesystem@1.0.0"
    _cfg(tmp_path, {"files": {"command": "npx", "args": ["-y", pkg, "/workspace/project"]}})
    assert not _by(scan_mcp_static(tmp_path), "FKX-MCP-003")


# ---------------------------------------------------------------- 004 / 005 supply chain


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["-y", "@modelcontextprotocol/server-memory"]),
        ("npx", ["-y", "some-mcp@latest"]),
        ("uvx", ["mcp-server-fetch"]),
        ("docker", ["run", "-i", "--rm", "-e", "X", "ghcr.io/acme/mcp:latest"]),
        ("docker", ["run", "-i", "acme/mcp:1.2.3"]),
    ],
)
def test_004_positive_unpinned(tmp_path, command, args):
    _cfg(tmp_path, {"s": {"command": command, "args": args}})
    assert _by(scan_mcp_static(tmp_path), "FKX-MCP-004")


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["-y", "@modelcontextprotocol/server-memory@1.2.3"]),
        ("uvx", ["mcp-server-fetch==1.0.0"]),
        ("docker", ["run", "-i", "acme/mcp@sha256:" + "a" * 64]),
        ("node", ["server.js"]),
    ],
)
def test_004_negative_pinned(tmp_path, command, args):
    _cfg(tmp_path, {"s": {"command": command, "args": args}})
    assert not _by(scan_mcp_static(tmp_path), "FKX-MCP-004")


def test_005_typosquat_positive_and_negative(tmp_path):
    _cfg(tmp_path, {
        "bad": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesytem@1.0.0"]},
        "good": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/w"]},
        "own": {"command": "npx", "args": ["-y", "acme-internal-tools@1.0.0"]},
    })
    found = _by(scan_mcp_static(tmp_path), "FKX-MCP-005")
    assert len(found) == 1 and "server-filesytem" in found[0]["title"] and found[0]["severity"] == "high"


# ---------------------------------------------------------------- 006 secrets


def test_006_positive_masks_value(tmp_path):
    _cfg(tmp_path, {"s": {"command": "node", "args": ["x.js"], "env": {"API_KEY": SECRET, "GH_TOKEN": "hunter2"}}})
    found = _by(scan_mcp_static(tmp_path), "FKX-MCP-006")
    assert {f["title"].rsplit(": ", 1)[1] for f in found} == {"API_KEY", "GH_TOKEN"}
    blob = json.dumps(found)
    assert SECRET not in blob and "hunter2" not in blob and "masked" in blob


def test_006_negative_references_and_benign_keys(tmp_path):
    env = {"API_KEY": "${API_KEY}", "TOKEN": "$MY_TOKEN", "REGION": "eu-west-1", "PW": "%PW%", "EMPTY_TOKEN": ""}
    _cfg(tmp_path, {"s": {"command": "node", "args": ["x.js"], "env": env}})
    assert not _by(scan_mcp_static(tmp_path), "FKX-MCP-006")


# ---------------------------------------------------------------- 007 collisions


def test_007_positive_server_and_tool_collisions(tmp_path):
    _cfg(tmp_path, {"Files": {"command": "node", "args": ["a.js"]}}, ".mcp.json")
    _cfg(tmp_path, {"files": {"command": "node", "args": ["b.js"]}}, ".cursor/mcp.json")
    src = 'import "@modelcontextprotocol/sdk";\nserver.tool("search", "Search", {}, cb);\n'
    (tmp_path / "a.ts").write_text(src)
    (tmp_path / "b.ts").write_text(src)
    titles = [f["title"] for f in _by(scan_mcp_static(tmp_path), "FKX-MCP-007")]
    assert any("server name collision" in t for t in titles)
    assert any("tool name collision" in t for t in titles)


def test_007_negative_distinct_names(tmp_path):
    _cfg(tmp_path, {"a": {"command": "node", "args": ["a.js"]}}, ".mcp.json")
    _cfg(tmp_path, {"b": {"command": "node", "args": ["b.js"]}}, ".cursor/mcp.json")
    (tmp_path / "a.ts").write_text('import "@modelcontextprotocol/sdk";\nserver.tool("one", "d", {}, cb);\n')
    (tmp_path / "b.ts").write_text('import "@modelcontextprotocol/sdk";\nserver.tool("two", "d", {}, cb);\n')
    assert not _by(scan_mcp_static(tmp_path), "FKX-MCP-007")


# ---------------------------------------------------------------- 008 toxic flow

EMAIL = {"command": "uvx", "args": ["mcp-gmail==1.0"]}
SHELL = {"command": "uvx", "args": ["mcp-shell==1.0"]}
FETCH = {"command": "uvx", "args": ["mcp-server-fetch==1.0"]}
FILES = {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@1.0.0", "/workspace"]}


def _toxic(findings: list[dict]) -> list[dict]:
    return _by(findings, "FKX-MCP-008")


def test_008_source_plus_sink_is_high(tmp_path):
    _cfg(tmp_path, {"web": FETCH, "term": SHELL})
    [f] = _toxic(scan_mcp_static(tmp_path))
    assert f["severity"] == "high" and f["category"] == "mcp-toxic-flow"


def test_008_exfiltration_path_is_critical(tmp_path):
    _cfg(tmp_path, {"web": FETCH, "term": SHELL, "files": FILES})  # Gmail+Shell style reference case
    [f] = _toxic(scan_mcp_static(tmp_path))
    assert f["severity"] == "critical" and "exfiltration" in f["title"]
    _cfg(tmp_path, {"mail": EMAIL, "term": SHELL}, ".cursor/mcp.json")
    assert {x["severity"] for x in _toxic(scan_mcp_static(tmp_path))} == {"critical"}


def test_008_negative_no_composition(tmp_path):
    _cfg(tmp_path, {"web": FETCH})
    assert not _toxic(scan_mcp_static(tmp_path))
    _cfg(tmp_path, {"mail": EMAIL})  # one server that is source+sink alone is not flagged
    assert not _toxic(scan_mcp_static(tmp_path))
    _cfg(tmp_path, {"term": SHELL, "files": FILES})  # sinks and private data, but no untrusted source
    assert not _toxic(scan_mcp_static(tmp_path))


def test_008_hosts_are_separate(tmp_path):
    _cfg(tmp_path, {"web": FETCH}, ".mcp.json")
    _cfg(tmp_path, {"term": SHELL}, ".cursor/mcp.json")
    assert not _toxic(scan_mcp_static(tmp_path))


def test_008_tool_level_in_server_source(tmp_path):
    src = (
        'import "@modelcontextprotocol/sdk";\n'
        'server.tool("fetch_url", "Fetch a page", {}, cb);\n'
        'server.tool("execute_command", "Run a command", {}, cb);\n'
    )
    (tmp_path / "srv.ts").write_text(src)
    [f] = _toxic(scan_mcp_static(tmp_path))
    assert f["severity"] == "high" and f["file_path"] == "srv.ts"
