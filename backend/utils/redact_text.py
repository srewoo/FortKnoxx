"""Take credentials and personal data out of text that is about to leave the database in a report.

Works on text, not parsed JSON: stored bodies are cut at a length and are often
not valid JSON any more. It is pattern-based, so it can miss a secret that looks
like ordinary text; the report says so.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from engines.api_testing.detectors import credential_key, scan_text

MASK = "<masked>"
_EXTRA_KEYS = frozenset({"authorization", "cookie", "otp", "pin", "cvv", "session", "sessionid", "token"})
_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
                      "x-auth-token", "x-csrf-token"})  # fmt: skip

# "key": "value" (also an unterminated value at a cut), key=value, and name="key" value="...".
_JSON_PAIR = re.compile(
    r'(?P<q>["\'])(?P<key>[\w.\-]{1,64})(?P=q)(?P<sep>\s*:\s*)(?P<val>"(?:[^"\\]|\\.)*"?|[^,}\]\s]+)'
)
_FORM_PAIR = re.compile(r"(?P<pre>^|[?&;\s])(?P<key>[\w.\-]{1,64})=(?P<val>[^&\s\"'<>;]*)")
_INPUT_TAG = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_NAME_ATTR = re.compile(r"""\bname\s*=\s*["']?([\w.\-]+)""", re.IGNORECASE)
_VALUE_ATTR = re.compile(r"""\bvalue\s*=\s*(["'])[^"']*\1""", re.IGNORECASE)
_EMAIL = re.compile(r"\b([A-Za-z0-9])[A-Za-z0-9._%+\-]*@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
_USERINFO = re.compile(r"(?P<scheme>\b[a-z][a-z0-9+.\-]*://)[^/\s@:]+(?::[^/\s@]*)?@", re.IGNORECASE)
_BEARER = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=\-]{8,}", re.IGNORECASE)


def _secret_key(key: str) -> bool:
    plain = key.lower().replace("-", "").replace("_", "")
    return plain in _EXTRA_KEYS or credential_key(key, url_param=True)


def _json_pair(match: re.Match[str]) -> str:
    if not _secret_key(match["key"]):
        return match.group(0)
    quote = match["q"]
    return f'{quote}{match["key"]}{quote}{match["sep"]}"{MASK}"'


def _form_pair(match: re.Match[str]) -> str:
    if not _secret_key(match["key"]) or not match["val"]:
        return match.group(0)
    return f'{match["pre"]}{match["key"]}={MASK}'


def _input_tag(match: re.Match[str]) -> str:
    name = _NAME_ATTR.search(match.group(0))
    if not name or not _secret_key(name.group(1)):
        return match.group(0)
    return _VALUE_ATTR.sub(lambda m: f"value={m.group(1)}{MASK}{m.group(1)}", match.group(0))


def redact(text: str) -> str:
    """``text`` with credentials, tokens, e-mail addresses and URL userinfo replaced."""
    if not text:
        return text
    out = _USERINFO.sub(lambda m: m["scheme"], text)
    out = _BEARER.sub(lambda m: f"{m.group(1)} {MASK}", out)
    out = _JSON_PAIR.sub(_json_pair, out)
    out = _FORM_PAIR.sub(_form_pair, out)
    out = _INPUT_TAG.sub(_input_tag, out)
    for hit in list(scan_text(out)):
        out = out.replace(hit.raw, hit.detector.mask(hit.raw))
    return _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", out)


def redact_headers(headers: Any) -> dict[str, str]:
    """Header values, with the ones that carry a session replaced whole."""
    if not isinstance(headers, Mapping):
        return {}
    return {
        str(name): MASK if str(name).lower() in _HEADERS else redact(str(value))
        for name, value in headers.items()
    }


def redact_tree(value: Any, depth: int = 0) -> Any:
    """Every string of a JSON-like value redacted; keys that name a credential lose their value."""
    if depth > 12:
        return MASK
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, Mapping):
        return {
            str(k): MASK if _secret_key(str(k)) and isinstance(v, str | int | float) and v not in ("", None)
            else redact_tree(v, depth + 1)
            for k, v in value.items()
        }  # fmt: skip
    if isinstance(value, list | tuple):
        return [redact_tree(v, depth + 1) for v in value]
    return value
