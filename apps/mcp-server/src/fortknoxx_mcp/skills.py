"""Defensive review skills served over MCP (improvedVersion.md section 11.2).

Skills live in ``skills/<name>/SKILL.md`` inside the package so they ship with
the wheel. Each has frontmatter (``name``, ``description``, ``rule_ids``) that
links it to FortKnoxx rule IDs. Everything here is read-only static content.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.types import Resource, ResourceTemplate, Tool

SKILLS_DIR = Path(__file__).parent / "skills"
URI_PREFIX = "fortknoxx://skills/"
_SKILL_FILE = "SKILL.md"


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    rule_ids: tuple[str, ...]
    body: str  # full markdown, frontmatter included


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse the small YAML subset used by skills: scalars and ``- item`` lists."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("missing frontmatter")
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration:
        raise ValueError("unterminated frontmatter") from None
    meta: dict[str, Any] = {}
    key: str | None = None
    for line in lines[1:end]:
        if line.lstrip().startswith("- ") and key is not None:
            meta.setdefault(key, []).append(line.lstrip()[2:].strip())
        elif ":" in line and not line.startswith(" "):
            key, _, value = line.partition(":")
            key = key.strip()
            meta[key] = value.strip() if value.strip() else []
    return meta, "\n".join(lines[end + 1 :])


def load_skills(root: Path | None = None) -> dict[str, Skill]:
    skills: dict[str, Skill] = {}
    base = root or SKILLS_DIR
    for path in sorted(base.glob(f"*/{_SKILL_FILE}")):
        text = path.read_text(encoding="utf-8")
        meta, _ = parse_frontmatter(text)
        skills[path.parent.name] = Skill(
            name=str(meta.get("name", "")),
            description=str(meta.get("description", "")),
            rule_ids=tuple(meta.get("rule_ids") or ()),
            body=text,
        )
    return skills


def _matches(rule_id: str, pattern: str) -> bool:
    """Prefix match in both directions; a trailing ``*`` is a wildcard."""
    rule, pat = rule_id.strip().lower(), pattern.strip().lower().rstrip("*")
    return bool(rule) and (rule.startswith(pat) or pat.startswith(rule))


def skills_for_rule(rule_id: str, skills: dict[str, Skill] | None = None) -> list[str]:
    pool = skills if skills is not None else load_skills()
    return [n for n, s in pool.items() if any(_matches(rule_id, p) for p in s.rule_ids)]


def get_skill(name: str, skills: dict[str, Skill] | None = None) -> str:
    pool = skills if skills is not None else load_skills()
    if name not in pool:
        raise KeyError(f"Unknown skill: {name}. Available: {', '.join(pool) or 'none'}")
    return pool[name].body


def _tools() -> list[Tool]:
    def schema(prop: str, desc: str) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {prop: {"type": "string", "description": desc}},
            "required": [prop],
            "additionalProperties": False,
        }

    return [
        Tool(
            name="fortknoxx.get_skill",
            description="Return a defensive review skill (markdown): checklist, fixes, retest notes.",
            inputSchema=schema("name", "Skill name, e.g. fortknoxx-jwt-review."),
        ),
        Tool(
            name="fortknoxx.skills_for_rule",
            description="Find defensive skills for a FortKnoxx rule ID (prefix match, e.g. FKX-GHA-004).",
            inputSchema=schema("rule_id", "FortKnoxx rule or test ID."),
        ),
    ]


TOOLS: list[Tool] = _tools()
TOOL_NAMES = frozenset(t.name for t in TOOLS)
RESOURCE_TEMPLATES: list[ResourceTemplate] = [
    ResourceTemplate(uriTemplate=URI_PREFIX + "{name}", name="Defensive skill", mimeType="text/markdown")
]


def list_resources() -> list[Resource]:
    return [
        Resource(
            uri=URI_PREFIX + name,  # type: ignore[arg-type]
            name=name,
            description=skill.description,
            mimeType="text/markdown",
        )
        for name, skill in load_skills().items()
    ]


def read_resource(uri: str) -> str | None:
    """Return skill markdown for ``fortknoxx://skills/<name>``; None if not ours."""
    if not uri.startswith(URI_PREFIX):
        return None
    return get_skill(uri.removeprefix(URI_PREFIX))


def call_tool(name: str, args: dict[str, Any]) -> str | None:
    if name not in TOOL_NAMES:
        return None
    if name == "fortknoxx.get_skill":
        return get_skill(args["name"])
    return json.dumps({"rule_id": args["rule_id"], "skills": skills_for_rule(args["rule_id"])}, indent=2)
