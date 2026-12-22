"""Where escaped data still is not safe.

A sanitizer is only right for the position it was written for: ``html.escape``
does nothing inside ``<script>`` or an unquoted attribute, and ``shlex.quote``
output placed between quotes is unquoted again. The verifiers track values, not
positions, so before refuting a finding *because of a sanitizer* they ask
whether any string literal in the file builds such a position. File-wide on
purpose: the template may be a constant or written by an earlier statement, and
a wrong "yes" only keeps the finding.
"""

from __future__ import annotations

import re
from typing import Any

from .values import NO_CONST, Taint, Val

ESCAPING_REASON = "escaped data may reach a position where escaping does not hold; finding kept"
_HOLE = "\0"  # stands for any placeholder
_PLACEHOLDER = re.compile(r"\$?\{[^{}]*\}|%\(\w+\)\w|%[-+\d.]*[a-zA-Z]")
_LITERALS = frozenset({"string", "string_literal", "template_string"})

_XSS = re.compile(
    r"<\s*(?:script|style|iframe|object|embed|!--)"
    r"|\b(?:srcset|srcdoc|style|on[a-z]+)\s*=(?!=)"
    # A URL attribute is fine only when quoted and starting with a fixed path.
    r"|\b(?:href|src|action|formaction|data)\s*=(?!=)(?!\s*\"(?:[/?#]|https?://[\w.-]+/))"
    r"|javascript:"
    # Unquoted or single-quoted attribute, after any complete attributes.
    r"|<[a-z](?:[^<>\"'=]|=\s*\"[^\"]*\"|=\s*'[^']*')*=\s*(?:\0|$|'[^'<>]*(?:\0|$))"
    r"|^[^<>]*\s[\w-]+=(?:\0|'|$)",
    re.IGNORECASE,
)
_QUOTED_HOLE = re.compile(r"(['\"`])[^'\"`\0]*\0[^'\"`]*\1")
_NESTED_SHELL = re.compile(r"\b(?:ba|z|da|k)?sh\s+-\w*c\b|\b(?:eval|ssh|su|xargs)\b")
_APOSTROPHE = re.compile(r"(?<=\w)'(?=\w)")


def leans_on_sanitizer(val: Val, family: str) -> bool:
    """Attacker data that only a sanitizer makes safe for ``family``."""
    if val.taint == Taint.TAINTED and family in val.sanitized_for:
        return True
    return val.container is not None and leans_on_sanitizer(val.container.get(NO_CONST), family)


def _body(raw: str) -> str:
    """Literal text without prefix and delimiters, placeholders blanked."""
    text = re.sub(r"^[a-zA-Z]{0,3}(?=['\"`])", "", raw)
    for quote in ('"""', "'''", '"', "'", "`"):
        if text.startswith(quote) and text.endswith(quote) and len(text) >= 2 * len(quote):
            text = text[len(quote) : -len(quote)]
            break
    text = text.replace('\\"', '"').replace("\\'", "'")
    return _PLACEHOLDER.sub(_HOLE, text)


def _breaks_quoting(text: str) -> bool:
    plain = _APOSTROPHE.sub("", text)
    if _QUOTED_HOLE.search(plain) or _NESTED_SHELL.search(plain):
        return True
    return any(plain.count(q) % 2 for q in "'\"`")


def escaping_may_not_hold(family: str, root: Any, source: bytes) -> bool:
    """Whether some literal under ``root`` puts data where escaping fails."""
    if family == "xss":

        def risky(text: str) -> bool:
            return _XSS.search(text) is not None
    elif family == "injection.command":
        risky = _breaks_quoting
    else:
        return False
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _LITERALS:
            docstring = node.parent is not None and node.parent.type == "expression_statement"
            raw = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
            if not docstring and risky(_body(raw)):
                return True
        stack.extend(node.named_children)
    return False
