"""Heuristics deciding which middleware / decorators count as access guards."""

from __future__ import annotations

import re

_KEYWORDS = re.compile(
    r"auth|guard|logged_?in|login_?required|require_?login|admin|role|permission|protect|"
    r"jwt|passport|session|acl|owner|deny|allow|verify_?(?:token|jwt)|bearer|"
    r"token_required|scope|csrf",
    re.IGNORECASE,
)
_PREFIXED = re.compile(r"(?:^|\.)(?:is|can|has|require|check)[A-Z_]")


def is_guard_name(name: str) -> bool:
    """True when ``name`` looks like an authn/authz check."""
    return bool(_KEYWORDS.search(name) or _PREFIXED.search(name))


_CALLEE = re.compile(r"^((?:new\s+)?[\w$]+(?:\s*\.\s*[\w$]+)*)\s*(?:\(|$)")
_NOT_NAMES = frozenset({"function", "async", "await", "new", "return"})


def callee_name(expr: str) -> str | None:
    """Return ``security.isAuthorized`` for ``security.isAuthorized()``."""
    m = _CALLEE.match(expr.strip())
    if not m:
        return None
    name = re.sub(r"\s+", "", m.group(1))
    return None if name in _NOT_NAMES else name


def middleware_guards(trailing: list[str]) -> list[str]:
    """Guards among the arguments that follow the path in ``app.get(path, ...)``.

    The last argument is normally the handler, so it is only inspected when
    it is the sole argument *and* a call (``app.get('/x', guard())``).
    """
    candidates = trailing[:-1] if len(trailing) > 1 else [a for a in trailing if a.rstrip().endswith(")")]
    out: list[str] = []
    for arg in candidates:
        name = callee_name(arg)
        if name and is_guard_name(name):
            out.append(name)
    return out


def dedupe(items: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Order-preserving de-duplication."""
    return tuple(dict.fromkeys(items))
