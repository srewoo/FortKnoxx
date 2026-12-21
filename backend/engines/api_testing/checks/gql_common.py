"""Shared GraphQL helpers for the FK-GQL tests (task 4.6): send, parse, path lookup."""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

from engines.api_testing.actions import act
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession

MAX_N = 100  # hard cap on aliases / batch size: this is a cap check, not a DoS


async def post(label: str, session: IdentitySession, url: str,
               body: Any) -> tuple[httpx.Response | None, Step, float]:
    """POST a GraphQL body (object or batch array) as ``session``; returns the elapsed seconds too."""
    start = time.perf_counter()
    resp, step = await act(label, session, "POST", url, json=body)
    return resp, step, time.perf_counter() - start


def query_body(query: str) -> dict[str, str]:
    return {"query": query}


def parse(resp: httpx.Response | None) -> Any:
    """JSON body, or ``None`` when absent or not JSON."""
    if resp is None:
        return None
    try:
        return json.loads(resp.text)
    except ValueError:
        return None


def error_messages(doc: Any) -> list[str]:
    """All ``errors[].message`` strings of a GraphQL response (or of each batch item)."""
    docs = doc if isinstance(doc, list) else [doc]
    out: list[str] = []
    for item in docs:
        errors = item.get("errors") if isinstance(item, dict) else None
        if isinstance(errors, list):
            out += [str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in errors]
    return out


def dig(doc: Any, path: str) -> list[Any]:
    """Leaf values at a dotted ``path`` below ``doc['data']``; ``*`` fans out over a list, digits index it."""
    nodes: list[Any] = [doc.get("data") if isinstance(doc, dict) else None]
    for seg in path.split("."):
        nxt: list[Any] = []
        for node in nodes:
            if seg == "*" and isinstance(node, list):
                nxt += node
            elif seg.isdigit() and isinstance(node, list) and int(seg) < len(node):
                nxt.append(node[int(seg)])
            elif isinstance(node, dict) and seg in node:
                nxt.append(node[seg])
        nodes = nxt
    return [n for n in nodes if n is not None]


def has_data(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("data"), dict) and bool(doc["data"])


_INTROSPECTION_OFF = re.compile(r"introspection|__schema", re.IGNORECASE)


def introspection_rejected(resp: httpx.Response | None) -> bool:
    """The server refused ``__schema`` (an error, and no schema in the data)."""
    doc = parse(resp)
    if resp is None or doc is None:
        return False
    schema_returned = isinstance(doc, dict) and isinstance(doc.get("data"), dict) and doc["data"].get("__schema")
    if schema_returned:
        return False
    return bool(error_messages(doc)) or (resp.status_code >= 400 and bool(_INTROSPECTION_OFF.search(resp.text)))
