"""A first draft from what a scan saw. Restrictions are pre-filled; permissions are only suggested."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from engines.api_testing.expected.model import AccessPolicy, Rule
from services.api_catalog import normalise

_SEEN = ("confirmed", "likely")
_ASK = {
    "public": "Visitors who are not signed in reached this. Is it public?",
    "signed_in": "Another signed-in user reached this, a visitor did not. Is it shared by all signed-in users?",
}


def _valid(method: str, path: str) -> bool:
    if "**" in path:  # observed or harvested routes never become prefix rules
        return False
    try:
        Rule(method=method, path=path, audience="owner")  # type: ignore[arg-type]
    except ValidationError:
        return False
    return True


def _guard_note(code_routes: list[dict[str, Any]], method: str, path: str) -> str | None:
    for doc in code_routes:
        same = str(doc.get("method", "")).upper() == method and normalise(
            str(doc.get("template", ""))
        ) == normalise(path)
        if same and doc.get("guards"):
            where = (
                f"{doc.get('file') or 'the code'}:{doc.get('line')}"
                if doc.get("line")
                else str(doc.get("file"))
            )
            return f"Code guards this with {', '.join(map(str, doc['guards']))[:120]} ({where}). Limit to which roles?"
    return None


def from_scan(
    rows: list[dict[str, Any]], existing: dict[str, Any] | None, code_routes: list[dict[str, Any]]
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """``(document, suggestions)``. Rules already in ``existing`` are never touched."""
    base = AccessPolicy.model_validate(existing or {}).model_dump(mode="json")
    if not base["roles"]:
        base["roles"] = [{"name": "user", "inherits": [], "any_object": "none"}]
    taken = {(r["method"], normalise(r["path"])) for r in base["rules"]}
    seen: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if row.get("test_id") and row.get("method") and row.get("path"):
            seen.setdefault((str(row["method"]).upper(), str(row["path"])), []).append(row)
    suggestions: list[dict[str, str]] = []
    for (method, path), group in sorted(seen.items()):
        if (method, normalise(path)) in taken or not _valid(method, path):
            continue
        users = [r for r in group if r.get("actor") != "anonymous"]
        visitors = [r for r in group if r.get("actor") == "anonymous"]
        user_in = any(r.get("outcome") in _SEEN for r in users)
        visitor_in = any(r.get("outcome") in _SEEN for r in visitors)
        refused = bool(users) and all(r.get("refused") for r in users)
        label = f"{method} {path}"
        # A permission is never written here; a refusal that was really seen is.
        audience = "owner" if refused and not visitor_in else "unspecified"
        if visitor_in:
            suggestions.append({"rule": label, "audience": "public", "text": _ASK["public"]})
        elif user_in:
            suggestions.append({"rule": label, "audience": "signed_in", "text": _ASK["signed_in"]})
        if note := _guard_note(code_routes, method, path):
            suggestions.append({"rule": label, "audience": "roles", "text": note})
        base["rules"].append({"method": method, "path": path, "audience": audience, "roles": [],
                              "role_overrides": {}, "shared_when": None, "note": ""})  # fmt: skip
        taken.add((method, normalise(path)))
    base["rules"] = base["rules"][:1000]
    return base, suggestions
