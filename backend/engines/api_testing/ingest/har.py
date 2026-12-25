"""HAR 1.2 import (task 4.9): explicit capture exported from a browser, never live interception."""

from __future__ import annotations

from typing import Any

from engines.api_testing.ingest.model import (
    FILE,
    MULTIPART,
    URLENCODED,
    FormFields,
    ImportedExchange,
    build_exchange,
)


class IngestFormatError(ValueError):
    """The uploaded document is not the expected format."""


def _pairs(items: Any) -> list[tuple[str, str]]:
    return [(str(i["name"]), str(i.get("value", ""))) for i in items or []
            if isinstance(i, dict) and isinstance(i.get("name"), str)]


def _post_body(post: dict[str, Any]) -> str | FormFields | None:
    """``postData``: a form's ``params`` when the browser listed them, else its text (HAR 1.2)."""
    mime = str(post.get("mimeType") or "").split(";")[0].strip().lower()
    params = post.get("params")
    if mime in (URLENCODED, MULTIPART) and isinstance(params, list) and params:
        return [(str(p["name"]), FILE if p.get("fileName") else str(p.get("value", "")))
                for p in params if isinstance(p, dict) and isinstance(p.get("name"), str)]
    text = post.get("text")
    return text if isinstance(text, str) else None


def parse_har(doc: Any, allowed_hosts: set[str]) -> list[ImportedExchange]:
    """Entries whose host is not in ``allowed_hosts`` are dropped."""
    log = doc.get("log") if isinstance(doc, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise IngestFormatError("not a HAR document: missing log.entries")
    allowed = {h.lower().rstrip(".") for h in allowed_hosts}
    out: list[ImportedExchange] = []
    for entry in entries:
        request = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(request, dict) or not isinstance(request.get("url"), str) \
                or not isinstance(request.get("method"), str):
            continue
        response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        post = request.get("postData") if isinstance(request.get("postData"), dict) else {}
        content = response.get("content") if isinstance(response.get("content"), dict) else {}
        ex = build_exchange(
            request["method"], request["url"], _pairs(request.get("headers")), _post_body(post),
            response.get("status") if isinstance(response.get("status"), int) else None,
            content.get("mimeType") or next((v for n, v in _pairs(response.get("headers"))
                                              if n.lower() == "content-type"), None),
            extra_auth=("Cookie",) if request.get("cookies") else (),
            request_content_type=post.get("mimeType") if isinstance(post.get("mimeType"), str) else None)
        if ex is not None and ex.host in allowed:
            out.append(ex)
    return out
