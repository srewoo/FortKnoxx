"""Shared exchange model and masking for explicit traffic ingestion (task 4.9, ADR-011).

Only what a route catalogue needs is kept. Credentials never are: auth,
cookie and API-key header *values* are replaced by ``MASK`` (the header name
stays, so a later step knows which auth scheme the app uses), sensitive URL
query values and JSON/form body fields are masked, and response headers are
never stored.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from engines.api_testing.ledger import heuristic_template

MASK = "<masked>"
MAX_BODY_CHARS = 8192
FILE = "<file>"  # stands for an uploaded file; neither its name nor its content is kept
URLENCODED, MULTIPART = "application/x-www-form-urlencoded", "multipart/form-data"
FormFields = list[tuple[str, str]]
_SENSITIVE_NAME = re.compile(
    r"(authori[sz]ation|cookie|api[-_]?key|x-auth|auth[-_]?token|token|secret|passw(or)?d|passwd|"
    r"credential|session|csrf|xsrf|signature|bearer|jwt)", re.IGNORECASE)
_TEXT_SECRET = re.compile(r"(?i)\b([\w-]*(?:passw(?:or)?d|token|secret|api[_-]?key|authorization)[\w-]*)=[^&\s]+")
_BODY_KEY_RE = re.compile(r"(?i)(passw|secret|token|api[_-]?key|credential|authorization|session|jwt|otp|pin$)")
_AUTH_SCHEMES = ("authorization", "proxy-authorization", "cookie")


def is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name))


@dataclass(frozen=True)
class ImportedExchange:
    method: str
    url: str
    template: str
    host: str
    request_headers: dict[str, str] = field(default_factory=dict)
    auth_header_names: tuple[str, ...] = ()
    request_body: Any = None
    status: int | None = None
    response_content_type: str | None = None
    request_content_type: str | None = None


def mask_headers(headers: list[tuple[str, str]]) -> tuple[dict[str, str], tuple[str, ...]]:
    """Returns (headers with credential values masked, names that carried credentials)."""
    out: dict[str, str] = {}
    auth: list[str] = []
    for name, value in headers:
        if name.lower() in {"set-cookie", "host", "content-length"}:
            continue
        if name.lower() in _AUTH_SCHEMES or is_sensitive_name(name):
            out[name] = MASK
            if name not in auth:
                auth.append(name)
        else:
            out[name] = str(value)[:512]
    return out, tuple(auth)


def mask_url(url: str) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))
    pairs = [(k, MASK if is_sensitive_name(k) else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, urlencode(pairs), ""))


def _mask_json(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return MASK
    if isinstance(value, dict):
        return {k: MASK if _BODY_KEY_RE.search(str(k)) else _mask_json(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_json(v, depth + 1) for v in value[:50]]
    return value


def _mask_form(pairs: FormFields) -> dict[str, Any]:
    """A form as an object; a repeated name becomes a list."""
    out: dict[str, Any] = {}
    for name, value in pairs[:100]:
        item = MASK if _BODY_KEY_RE.search(name) else str(value)[:512]
        if name not in out:
            out[name] = item
        else:
            out[name] = [*(out[name] if isinstance(out[name], list) else [out[name]]), item][:50]
    return out


def mask_body(raw: bytes | str | FormFields | None, content_type: str | None = None) -> Any:
    """Bounded, masked body: parsed JSON or form when possible, else truncated masked text."""
    if raw is None or raw == b"" or raw == "" or raw == []:
        return None
    if isinstance(raw, list):
        return _mask_form(raw)
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    if len(text) > MAX_BODY_CHARS * 4:
        return {"_truncated": True}
    if content_type == URLENCODED:
        return _mask_form(parse_qsl(text[:MAX_BODY_CHARS], keep_blank_values=True))
    try:
        masked: Any = _mask_json(json.loads(text))
        if len(json.dumps(masked)) <= MAX_BODY_CHARS:
            return masked
        return {"_truncated": True}
    except ValueError:
        return _TEXT_SECRET.sub(lambda m: f"{m.group(1)}={MASK}", text[:MAX_BODY_CHARS])


def _media(value: str | None) -> str | None:
    return (value or "").split(";")[0].strip().lower() or None


def build_exchange(method: str, url: str, headers: list[tuple[str, str]], body: bytes | str | FormFields | None,
                   status: int | None, response_content_type: str | None,
                   extra_auth: tuple[str, ...] = (), template: str | None = None,
                   request_content_type: str | None = None) -> ImportedExchange | None:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    masked, auth = mask_headers(headers)
    names = tuple(dict.fromkeys((*auth, *extra_auth)))
    sent_as = _media(request_content_type
                     or next((v for k, v in headers if k.lower() == "content-type"), None))
    return ImportedExchange(
        method=method.upper(), url=mask_url(url), template=template or heuristic_template(parts.path or "/"),
        host=parts.hostname.lower().rstrip("."), request_headers=masked, auth_header_names=names,
        request_body=mask_body(body, sent_as), status=status,
        response_content_type=_media(response_content_type),
        request_content_type=sent_as if body else None)
