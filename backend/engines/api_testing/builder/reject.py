"""Why a request was refused: the fields named, and a message with nothing sensitive in it.

The text is the target's. It can only add a body field to the next legitimate
attempt, never one that decides rights, ownership or the request's method, and
it never changes the address, the headers or the identity.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Set
from typing import Any

from engines.api_testing.builder import names

_MAX_READ = 4096
_MAX_PARSE = 256 * 1024  # a longer answer is not read at all, so nothing of it is kept
_MAX_MESSAGE = 300
_MAX_FIELDS = 20
_NAME = re.compile(r"[A-Za-z_][\w.\[\]-]{0,64}")
_REQUIRED_TEXT = re.compile(
    r"""['"]?\b([A-Za-z_][\w.-]{0,64})\b['"]?\s+(?:is\s+required|is\s+a\s+required\s+property)""",
    re.IGNORECASE,
)
# Words that stand before "is required" without naming a field, and envelope keys.
_NOT_FIELDS = frozenset(
    {"field", "value", "body", "parameter", "property", "this", "it", "request", "which", "status",
     "message", "error", "errors", "detail", "code", "success", "title_", "__proto__", "constructor",
     "prototype"}
)  # fmt: skip
_TEXT_KEYS = ("error", "message", "detail", "msg", "title")
_ENVELOPE = frozenset({*_TEXT_KEYS, "status", "success", "code", "type"})
# Bounded: the text is the target's, and unbounded runs backtrack quadratically.
_EMAIL = re.compile(r"[^\s@<>\"']{1,64}@[^\s@<>\"']{1,190}\.[^\s@<>\"',;:]{1,63}")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{20,}(?:\.[A-Za-z0-9+/=_-]+)*")


def _document(text: str) -> Any:
    if len(text) > _MAX_PARSE:
        return None
    try:
        return json.loads(text)  # whole: a cut document would be kept as if it were a message
    except (ValueError, RecursionError):
        return None


def _from_loc(entry: dict[str, Any]) -> str | None:
    loc = entry.get("loc")
    if not isinstance(loc, list) or len(loc) < 2 or loc[0] != "body":
        return None
    return ".".join(p for p in loc[1:] if isinstance(p, str))


def _from_entry(entry: dict[str, Any]) -> str | None:
    if entry.get("location", "body") != "body":
        return None
    return next((v for k in ("field", "path", "param") if isinstance(v := entry.get(k), str)), None)


def _by_field(doc: dict[str, Any], prefix: str = "", depth: int = 0) -> list[tuple[str, str]]:
    """``{field: [messages]}``, nested for nested objects (marshmallow, Django REST)."""
    found: list[tuple[str, str]] = []
    for key, value in doc.items():
        if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
            found.append((prefix + str(key), value[0]))
        elif isinstance(value, dict) and depth < 4:
            found += _by_field(value, f"{prefix}{key}.", depth + 1)
    return found


def _only_field_errors(doc: dict[str, Any], depth: int = 0) -> bool:
    """Every value is a list of messages, or an object of them; status words may stand beside."""
    for key, value in doc.items():
        if key in _ENVELOPE and not isinstance(value, dict | list):
            continue
        if isinstance(value, dict) and value and depth < 4:
            if not _only_field_errors(value, depth + 1):
                return False
        elif not (isinstance(value, list) and value and all(isinstance(v, str) for v in value)):
            return False
    return True


def _field_errors(doc: dict[str, Any], known: Set[str]) -> list[tuple[str, str]]:
    """``{field: [messages]}``. Outside ``errors`` a list of text may be another record's data.

    An unknown name is kept only when the whole document is field errors (Django REST,
    marshmallow), and then without its message.
    """
    if isinstance(errors := doc.get("errors"), dict):
        return _by_field(errors)
    pure = _only_field_errors(doc)
    return [
        (name, message if name in known else "")
        for name, message in _by_field(doc)
        if name in known or (pure and _NAME.fullmatch(name))
    ]


def _problems(doc: Any, known: Set[str]) -> list[tuple[str, str]]:
    """``(field, message)`` from the layouts understood; the field is "" when none is named."""
    if not isinstance(doc, dict):
        return []
    for key, locate in (("detail", _from_loc), ("errors", _from_entry)):
        if isinstance(entries := doc.get(key), list):
            return [
                (locate(e) or "", str(e.get("msg") or e.get("message") or ""))
                for e in entries[:100]
                if isinstance(e, dict)
            ]
    listed = _field_errors(doc, known)
    if any(message for _, message in listed):
        return listed
    return listed + [("", v) for k in _TEXT_KEYS if isinstance(v := doc.get(k), str)]


def _allowed(name: str) -> bool:
    if not _NAME.fullmatch(name) or name.lower() in _NOT_FIELDS:
        return False
    return not any(
        names.is_privilege(part)
        or names.is_method_override(part)
        or names.is_owner(part)
        or part.startswith("__")
        for part in name.split(".")
    )


def named_fields(text: str, known: Set[str] = frozenset()) -> list[str]:
    """Dotted body field paths the rejection is about."""
    doc = _document(text)
    problems = _problems(doc, known)
    found = [field for field, _ in problems if field]
    if not found and not (doc is None and _looks_like_json(text)):
        said = " ".join(m for _, m in problems) if doc is not None else text[:_MAX_READ]
        found = _REQUIRED_TEXT.findall(said)
    return [n for n in dict.fromkeys(found) if _allowed(n)][:_MAX_FIELDS]


def _leaves(value: Any, depth: int = 0) -> Iterable[str]:
    if isinstance(value, dict | list | tuple) and depth < 8:
        for item in value.values() if isinstance(value, dict) else value:
            yield from _leaves(item, depth + 1)
    elif isinstance(value, str | int | float) and str(value):
        yield str(value)


def scrub(text: str, sent: Iterable[Any]) -> str:
    """``text`` without any value that was sent, e-mail addresses or long tokens."""
    out = text[:_MAX_READ]
    for value in sorted(set(_leaves(list(sent))), key=len, reverse=True):
        short = len(value) < 4  # a short value is only removed where it stands alone
        pattern = rf"(?<!\w){re.escape(value)}(?!\w)" if short else re.escape(value)
        out = re.sub(pattern, "***", out)
    out = _TOKEN.sub("***", _EMAIL.sub("***", out))
    return " ".join("".join(c if c.isprintable() else " " for c in out).split())[:_MAX_MESSAGE]


def _looks_like_json(text: str) -> bool:
    return text.lstrip()[:1] in ("{", "[")


def summary(text: str, sent: Iterable[Any], known: Set[str] = frozenset()) -> str:
    """The error messages only: the rest of a response may echo the input or another record."""
    doc = _document(text)
    if doc is None:
        # Only a short plain sentence is a message; a page or an unreadable document is not.
        plain = len(text) <= _MAX_MESSAGE and not _looks_like_json(text) and "<" not in text[:1]
        return scrub(text, sent) if plain else ""
    said = "; ".join(": ".join(p for p in pair if p) for pair in _problems(doc, known)[:5])
    return scrub(said, sent)
