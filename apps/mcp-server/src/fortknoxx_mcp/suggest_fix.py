"""The ``suggest_fix`` tool: a patch with what was checked about it, or written advice."""

from __future__ import annotations

import json
from typing import Any

import httpx

from .api_client import ApiClient

_NO_PATCH = {400, 404, 503}
_ADVICE_NOTE = "verified: no (not_checked): this is written advice, not a patch.\n\n"


def _record(autofix: dict[str, Any]) -> str:
    """What was checked, step by step: an agent must not read "applies" as "fixed"."""
    check = autofix.get("verification") or {}
    reason = check.get("reason") or "The server sent no verification record"
    lines = [
        f"verified: {'yes' if check.get('verified') else 'no'} "
        f"({check.get('status', 'not_checked')}): {reason}"
    ]
    lines += [
        f"- {name}: {step.get('status')}: {step.get('reason')}"
        for name, step in (check.get("steps") or {}).items()
    ]
    if warnings := autofix.get("safety_warnings"):
        lines.append(f"safety warnings: {', '.join(sorted({w['rule'] for w in warnings}))}")
    return "\n".join(lines)


async def handle(api: ApiClient, arguments: dict[str, Any]) -> str:
    vuln_id = arguments["vulnerability_id"]
    provider = arguments.get("provider", "anthropic")
    model = arguments.get("model")
    try:
        autofix = await api.request_autofix(vulnerability_id=vuln_id, provider=provider, model=model)
        if autofix.get("diff"):
            return (
                f"{_record(autofix)}\n"
                f"applies_cleanly: {autofix.get('applies_cleanly')}\n"
                f"cached: {autofix.get('cached')}\n\n"
                f"```diff\n{autofix['diff']}\n```"
            )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code not in _NO_PATCH:
            raise
    result = await api.request_ai_fix(vulnerability_id=vuln_id, provider=provider, model=model)
    return _ADVICE_NOTE + (result.get("recommendation") or json.dumps(result, indent=2))
