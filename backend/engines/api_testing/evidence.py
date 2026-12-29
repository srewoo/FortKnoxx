"""Evidence bundles for proof-protocol findings (task 2.2).

A bundle is the ordered request/response chain with identities masked, a
diff between the control and attack responses, and a cURL reproduction
that uses ``$TOKEN_<identity>`` placeholders instead of real credentials.
Raw secrets never enter a bundle.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import shlex
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qsl, urlencode

import httpx

from engines.api_testing.credential_store import mask
from engines.api_testing.html_forms import CSRF_NAME
from engines.api_testing.identities import AUTH_HEADERS, Exchange

_BODY_LIMIT = 2000
_KEEP_RESPONSE_HEADERS = ("content-type", "location", "set-cookie", "www-authenticate")


@dataclass
class Step:
    label: str  # baseline | control | attack | read_back | setup | cleanup
    identity: str
    exchange: Exchange
    status: int | None
    response_headers: dict[str, str]
    body_excerpt: str
    body_sha256: str


def record(label: str, identity: str, exchange: Exchange, resp: httpx.Response | None) -> Step:
    """Capture a step with every auth value masked."""
    body = resp.text if resp is not None else ""
    headers = {k: v for k, v in (resp.headers.items() if resp is not None else [])
               if k.lower() in _KEEP_RESPONSE_HEADERS}
    if "set-cookie" in {k.lower() for k in headers}:
        headers = {k: ("<masked>" if k.lower() == "set-cookie" else v) for k, v in headers.items()}
    return Step(label, identity, _masked(exchange), resp.status_code if resp is not None else None,
                headers, _scrub(body[:_BODY_LIMIT]), hashlib.sha256(body.encode()).hexdigest())


_TOKEN_TAG = re.compile(r"<(?:input|meta)\b[^>]*>", re.IGNORECASE)
_TOKEN_ATTR = re.compile(r"""\b(value|content)\s*=\s*(["'])[^"']*\2""", re.IGNORECASE)
_NAME_ATTR = re.compile(r"""\bname\s*=\s*["']?([^"'\s>]+)""", re.IGNORECASE)


def _scrub(page: str) -> str:
    """A page excerpt without its anti-forgery tokens: they are session secrets while the session lives."""
    def clean(tag: re.Match[str]) -> str:
        name = _NAME_ATTR.search(tag.group(0))
        if not name or not CSRF_NAME.search(name.group(1)):
            return tag.group(0)
        return _TOKEN_ATTR.sub(lambda m: f"{m.group(1)}={m.group(2)}<masked>{m.group(2)}", tag.group(0))

    return _TOKEN_TAG.sub(clean, page) if "<" in page else page


def _masked(exchange: Exchange) -> Exchange:
    secret = AUTH_HEADERS | exchange.secret_headers
    headers = {k: (mask(v) if k.lower() in secret else v) for k, v in exchange.headers.items()}
    cookies = {k: mask(v) for k, v in exchange.cookies.items()}
    return replace(exchange, headers=headers, cookies=cookies)


def _without_tokens(content: bytes) -> str:
    """A form body with its CSRF tokens replaced: they belong to a session and expire with it."""
    pairs = parse_qsl(content.decode(errors="replace"), keep_blank_values=True)
    return urlencode([(k, "$CSRF_TOKEN" if CSRF_NAME.search(k) else v) for k, v in pairs], safe="$")


def curl_for(step: Step) -> str:
    """Reproduction command; credentials appear as ``$TOKEN_<identity>`` placeholders."""
    ex, placeholder = step.exchange, f"$TOKEN_{step.identity.upper().replace('-', '_')}"
    parts = ["curl", "-sS", "-X", ex.method, shlex.quote(ex.url)]
    for name, value in ex.headers.items():
        shown = placeholder if name.lower() in AUTH_HEADERS | ex.secret_headers else value
        parts += ["-H", shlex.quote(f"{name}: {shown}")]
    if ex.cookies:
        parts += ["-H", shlex.quote(f"Cookie: {placeholder}_COOKIES")]
    if ex.json is not None:
        parts += ["-H", "'Content-Type: application/json'", "--data", shlex.quote(json.dumps(ex.json))]
    elif ex.content is not None:
        parts += ["--data", shlex.quote(_without_tokens(ex.content))]
    return " ".join(parts)


def _normalise(body: str) -> list[str]:
    try:
        return json.dumps(json.loads(body), indent=1, sort_keys=True).splitlines()
    except ValueError:
        return body.splitlines()


def build_evidence(steps: list[Step]) -> dict[str, Any]:
    control = next((s for s in steps if s.label == "control"), None)
    attack = next((s for s in reversed(steps) if s.label == "attack"), None)
    diff = ""
    if control and attack:
        diff = "\n".join(difflib.unified_diff(_normalise(control.body_excerpt), _normalise(attack.body_excerpt),
                                              "control", "attack", lineterm="", n=1))[:_BODY_LIMIT]
    return {
        "chain": [
            {"label": s.label, "identity": s.identity, "method": s.exchange.method, "url": s.exchange.url,
             "request_headers": s.exchange.headers, "status": s.status, "response_headers": s.response_headers,
             "body_excerpt": s.body_excerpt, "body_sha256": s.body_sha256}
            for s in steps
        ],
        "control_vs_attack_diff": diff,
        "reproduce": curl_for(attack) if attack else None,
    }
