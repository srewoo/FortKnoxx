"""What would stop FortKnoxx creating issues, found before the first finding needs one."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from services.notify.jira.client import JiraClient, JiraError
from services.notify.models import JiraRule

# Set by FortKnoxx, or by Jira itself when left out.
_OURS = frozenset({"project", "issuetype", "summary", "description", "labels", "reporter"})
# What Jira answers for a project that is not there or not ours to see.
_NO_PROJECT = frozenset({"http_400", "http_404"})


async def _fields_of(client: JiraClient, rule: JiraRule) -> list[dict[str, Any]] | str:
    """The create screen's fields, or what is wrong with the project or type."""
    try:
        types = await client.issue_types(rule.project_key)
    except JiraError as exc:
        if exc.result.code not in _NO_PROJECT:
            raise
        return f"Project {rule.project_key}: not found, or this account may not create issues in it"
    wanted = rule.issue_type.lower()
    found = next((t for t in types if str(t.get("name", "")).lower() == wanted), None)
    if found is None:
        return f"Project {rule.project_key} has no issue type '{rule.issue_type}'"
    return await client.fields(rule.project_key, found.get("id"))


async def _problems_of(client: JiraClient, rule: JiraRule) -> list[str]:
    fields = await _fields_of(client, rule)
    if isinstance(fields, str):
        return [fields]
    where = f"Project {rule.project_key}, type {rule.issue_type}"
    present = {str(f.get("fieldId")) for f in fields}
    out = [
        f"{where}: the create screen has no {name} field, which FortKnoxx needs"
        for name, key in (("Labels", "labels"), ("Description", "description"))
        if key not in present
    ]
    for field in fields:
        key = str(field.get("fieldId"))
        if (
            field.get("required")
            and not field.get("hasDefaultValue")
            and key not in _OURS | set(rule.extra_fields)
        ):
            name = str(field.get("name") or "")[:80]
            out.append(f"{where}: needs the field {name} ({key}); give it in extra_fields")
    return out


async def problems(client: JiraClient, rules: Sequence[JiraRule]) -> list[str]:
    """Raises ``JiraError`` if Jira can't be reached or refuses the account."""
    await client.myself()
    found: list[str] = []
    for rule in rules:
        found += await _problems_of(client, rule)
    return found
