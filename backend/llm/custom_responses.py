"""Read what an "OpenAI-compatible" API really sends back.

Many are only roughly compatible: they stream when not asked to, send one JSON
object per line, answer in plain text, or name fields differently. Every reader
returns ``None`` when it can't recognise the answer, so nothing is guessed.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

_LIST_KEYS = ("data", "models", "results", "result", "items")
_ID_KEYS = ("id", "model", "name")
_ERROR_KEYS = ("message", "msg", "detail", "error", "error_description", "errors")


def is_html(resp: httpx.Response) -> bool:
    start = resp.text.lstrip("\ufeff \r\n\t")[:15].lower()
    return "text/html" in resp.headers.get("content-type", "") or start.startswith(("<!doctype", "<html"))


def _documents(resp: httpx.Response) -> list[Any]:
    """Every JSON value in the body: one for JSON, many for an event stream or JSON lines."""
    text = resp.text.lstrip("\ufeff").strip()
    try:
        return [json.loads(text)]
    except ValueError:
        pass
    docs = []
    for line in text.splitlines():
        try:
            docs.append(json.loads(line.removeprefix("data:").strip()))
        except ValueError:
            continue  # "[DONE]", "event: ...", ": keep-alive", blank lines
    return [doc for doc in docs if isinstance(doc, dict)]


def _plain_text(resp: httpx.Response) -> str:
    if not resp.headers.get("content-type", "").startswith("text/plain") or is_html(resp):
        return ""
    return resp.text.lstrip("\ufeff").strip()


def _message_in(value: Any) -> str:
    """The first readable text in an error value, whatever it is wrapped in."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return next(filter(None, map(_message_in, value)), "")
    if isinstance(value, dict):
        return next(filter(None, (_message_in(value.get(key)) for key in _ERROR_KEYS)), "")
    return ""


def error_text(resp: httpx.Response, api_key: str) -> str:
    """The API's own explanation, without the key. Empty if there is none worth showing."""
    docs = _documents(resp)
    # In a stream, only the event that carries the error counts.
    docs = [d for d in docs if isinstance(d, dict) and d.get("error")] or docs
    text = _message_in(docs) or ("" if docs else _plain_text(resp))
    return text.replace(api_key, "***")[:300]


def has_error(resp: httpx.Response) -> bool:
    """True for an error reported inside a 200 answer."""
    return any(isinstance(doc, dict) and doc.get("error") for doc in _documents(resp))


def _content(value: Any) -> str:
    """Message text: a string, or a list of parts like ``{"type": "text", "text": ...}``."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(_content(part.get("text") if isinstance(part, dict) else part) for part in value)
    return ""


def _answer_in(doc: dict[str, Any]) -> str | None:
    choices = doc.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        doc = choices[0]
    for key in ("message", "delta"):
        if isinstance(doc.get(key), dict):
            return _content(doc[key].get("content"))
    for key in ("text", "content", "output_text", "response"):
        if isinstance(doc.get(key), str | list):
            return _content(doc[key])
    return None


def chat_text(resp: httpx.Response) -> str | None:
    """The model's answer; pieces of a stream are joined."""
    docs = [doc for doc in _documents(resp) if isinstance(doc, dict)]
    pieces = [piece for piece in map(_answer_in, docs) if piece is not None]
    if pieces:
        return "".join(pieces)
    return None if docs else (_plain_text(resp) or None)


def _entries(value: Any) -> list[Any] | None:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        found = (_entries(value.get(key)) for key in _LIST_KEYS)
        return next((entries for entries in found if entries is not None), None)
    return None


def _model_id(entry: Any) -> str | None:
    if isinstance(entry, dict):
        entry = next((entry[key] for key in _ID_KEYS if isinstance(entry.get(key), str)), None)
    return entry if isinstance(entry, str) and entry else None


def model_ids(resp: httpx.Response) -> tuple[list[str | None], int] | None:
    """One page of model ids and the total the API reports. An entry without an id is ``None``."""
    docs = _documents(resp)
    if not docs:
        return None
    entries = _entries(docs[0]) if len(docs) == 1 else docs  # JSON lines: one model per line
    if entries is None:
        return None
    ids = [_model_id(entry) for entry in entries]
    if ids and not any(ids):
        return None
    total = docs[0].get("total") if isinstance(docs[0], dict) else None
    return ids, total if isinstance(total, int) else len(ids)
