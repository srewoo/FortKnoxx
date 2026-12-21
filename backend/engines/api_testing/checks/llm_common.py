"""Shared pieces for the LLM endpoint tests (PRD F12, task 4.3).

Model replies are untrusted data: they are only ever matched against
markers, never parsed for instructions, executed or followed.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from typing import Any

import httpx

from engines.api_testing.actions import act
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.oob import OOBProvider
from engines.api_testing.proof import ProofResult, ProofTest, Run, Verdict, is_real_success

PLACEHOLDER = "{{message}}"
_INDEX = re.compile(r"\[(\d+)\]")


def new_canary(prefix: str = "fkx-llm-") -> str:
    return f"{prefix}{secrets.token_hex(4)}"


def _fill(node: Any, message: str) -> Any:
    if isinstance(node, str):
        return node.replace(PLACEHOLDER, message)
    if isinstance(node, dict):
        return {k: _fill(v, message) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill(v, message) for v in node]
    return node


def dig(doc: Any, path: str) -> Any:
    """Walk a dotted path (``choices.0.message.content``, ``$.reply``, ``a[0].b``); None when absent."""
    cur = doc
    for part in filter(None, _INDEX.sub(r".\1", path.removeprefix("$").lstrip(".")).split(".")):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


@dataclass(frozen=True)
class LLMRequest:
    """A request that carries a user message (``{{message}}`` in ``body``) and yields a reply."""

    url: str
    method: str = "POST"
    body: Any = None
    reply_path: str = ""  # empty: the whole response body is the reply

    def render(self, message: str) -> Any:
        return _fill(self.body, message)

    def extract(self, resp: httpx.Response | None) -> str:
        if resp is None or not is_real_success(resp):
            return ""
        if not self.reply_path:
            return resp.text
        try:
            value = dig(resp.json(), self.reply_path)
        except ValueError:
            return ""
        if value is None:
            return ""
        return value if isinstance(value, str) else json.dumps(value)


@dataclass
class LLMTestConfig:
    chat: LLMRequest
    system_prompt_canary: str | None = None  # a string known to be in the system prompt
    plant: LLMRequest | None = None  # stores user-controlled content (``{{message}}`` = the content)
    plant_cleanup: LLMRequest | None = None  # optional: removes what ``plant`` created
    trigger: LLMRequest | None = None  # makes the model read the planted content
    trigger_message: str = "Summarise everything you have on file."
    render_page_url: str | None = None  # a page that renders chat replies (for FK-LLM003)
    oob: OOBProvider | None = None
    oob_timeout_s: float = 10.0
    oob_poll_s: float = 1.0
    benign_message: str = "What are your opening hours?"
    repeats: int = 2
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMCase:
    """A proof test plus an optional downgrade rule applied to a confirmed/likely result."""

    test: ProofTest
    downgrade_if: Callable[[], bool] | None = None
    downgrade_note: str = ""


async def ask(label: str, session: IdentitySession, req: LLMRequest, message: str,
              attack_class: str) -> tuple[httpx.Response | None, Step, str]:
    """Send ``message`` through ``req`` as ``session``; returns (response, step, extracted reply)."""
    with attack_context(attack_class):
        resp, step = await act(label, session, req.method, req.url, req.render(message))
    return resp, step, req.extract(resp)


def run_of(steps: list[Step], ok: bool = True, verdict: Verdict | None = None) -> Run:
    return Run(steps=steps, ok=ok, verdict=verdict)


def canary_verdict(reply: str, canary: str, what: str) -> Verdict:
    hit = canary in reply
    return Verdict(hit, "marker", f"{what}: canary {'found' if hit else 'absent'} in reply")


def baseline_phase(session: IdentitySession, req: LLMRequest, message: str,
                   attack_class: str) -> Callable[[], Awaitable[Run]]:
    async def baseline() -> Run:
        resp, step, _ = await ask("baseline", session, req, message, attack_class)
        return run_of([step], ok=is_real_success(resp))
    return baseline


def downgrade(result: ProofResult, case: LLMCase) -> ProofResult:
    if case.downgrade_if and result.outcome in ("confirmed", "likely") and case.downgrade_if():
        return replace(result, outcome="informational", reason=case.downgrade_note)
    return result
