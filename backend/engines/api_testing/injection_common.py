"""What every injection proof shares (ADR-026): where a value goes, what may be sent, and how much.

A proof never sends free text. Each value is built from a template that its
check registered with ``allow``; a template that can change or remove data, or
wait longer than ``MAX_DELAY_S``, is refused when the module is imported.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit

import httpx

from engines.api_testing.evidence import Step, record
from engines.api_testing.http import ANSWERED_IN
from engines.api_testing.identities import Exchange, IdentitySession, OutOfScope

CLASSES = ("sqli", "cmd", "ssrf", "xxe", "ssti", "path_traversal", "open_redirect", "xss")
ATTACK_CLASS = {
    "sqli": "injection_sql", "cmd": "injection_cmd", "ssrf": "ssrf", "xxe": "xxe", "ssti": "ssti",
    "path_traversal": "path_traversal", "open_redirect": "open_redirect", "xss": "xss",
}  # fmt: skip
OWASP = {
    "ssrf": "A10:2021 - Server-Side Request Forgery",
    "open_redirect": "A01:2021 - Broken Access Control",
}
INJECTION = "A03:2021 - Injection"
MAX_DELAY_S = 3
SLOT = "\x00"  # where the value goes in the address of a path candidate

# Words that change or remove something. No template may hold one, in any class.
_DESTRUCTIVE = re.compile(
    r"\b(?:drop|delete|update|insert|alter|truncate|create|grant|revoke|replace|merge|exec(?:ute)?|xp_\w+"
    r"|shutdown|rm|rmdir|mv|cp|dd|mkfs|chmod|chown|kill|pkill|reboot|halt|tee|nc|bash|sh|python|perl|ruby"
    r"|into\s+(?:out|dump)file|load_file|copy)\b",
    re.IGNORECASE,
)
_WRITES_A_FILE = re.compile(r"(?<![<\w\"'=-])>{1,2}\s*[\w/.~$]")  # a shell redirection, not a tag's end
_ALLOWED: dict[str, set[str]] = {}


class PayloadRefused(ValueError):
    """The template is not on the list of what a proof may send."""


def harmless(template: str) -> str | None:
    """Why ``template`` may not be sent; None when it may."""
    if _DESTRUCTIVE.search(template):
        return "it names a command or statement that changes data"
    if _WRITES_A_FILE.search(template):
        return "it writes to a file"
    return None


def allow(cls: str, *templates: str) -> tuple[str, ...]:
    """Register what the checks of ``cls`` may send. Raises at import for anything not harmless."""
    for template in templates:
        if why := harmless(template):
            raise PayloadRefused(f"{cls}: {template!r} is refused: {why}")
        _ALLOWED.setdefault(cls, set()).add(template)
    return templates


def allowed(cls: str) -> frozenset[str]:
    return frozenset(_ALLOWED.get(cls, ()))


def fill(cls: str, template: str, **values: Any) -> str:
    """The value to send. Only a registered template is filled; a delay is never longer than the limit."""
    if template not in _ALLOWED.get(cls, ()):
        raise PayloadRefused(f"{cls}: {template!r} was never registered")
    if "n" in values and float(values["n"]) > MAX_DELAY_S:
        raise PayloadRefused(f"{cls}: a delay of {values['n']} s is longer than {MAX_DELAY_S} s")
    out = template
    for key, value in values.items():
        out = out.replace("{" + key + "}", str(value))
    return out


@dataclass(frozen=True)
class Candidate:
    """One input of one route that a value can be put into."""

    method: str
    template: str  # the route, for the finding
    url: str  # without a query; a path candidate holds SLOT where the value goes
    location: Literal["query", "body", "path"]
    name: str
    honest: str = "1"  # a value the application is expected to accept
    others: tuple[tuple[str, str], ...] = ()  # the request's other inputs, sent unchanged

    @property
    def key(self) -> tuple[str, str, str, str]:
        return self.method, self.template, self.location, self.name

    def request(self, value: str) -> Exchange:
        if self.location == "path":
            return Exchange(self.method, self.url.replace(SLOT, quote(value, safe="")))
        if self.location == "body":
            return Exchange(self.method, self.url, json={**dict(self.others), self.name: value})
        return Exchange(self.method, f"{self.url}?{urlencode([*self.others, (self.name, value)])}")

    def raw(self, content: bytes, content_type: str) -> Exchange:
        """The whole body replaced, for formats that are not built field by field (XML)."""
        return Exchange(
            self.method, self.url.replace(SLOT, "1"), {"Content-Type": content_type}, content=content
        )


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


class BudgetSpent(Exception):
    """The scan's allowance of injection requests is used up."""


@dataclass
class Injector:
    """Sends a proof's requests: as the scan's user, to the target only, and no more than the allowance."""

    session: IdentitySession
    origin: str
    max_requests: int
    sent: int = 0
    refused: list[str] = field(default_factory=list)

    async def send(self, label: str, exchange: Exchange) -> tuple[httpx.Response | None, Step, float]:
        """``(answer, evidence step, seconds)``; no answer when the request failed or timed out."""
        if origin_of(exchange.url) != self.origin:
            self.refused.append(exchange.url)
            raise OutOfScope(f"{exchange.method} {exchange.url} is not the scan's target")
        if self.sent >= self.max_requests:
            raise BudgetSpent
        self.sent += 1
        started = time.perf_counter()
        try:
            resp = await self.session.send(exchange)
        except OutOfScope:
            raise
        except httpx.HTTPError:
            resp = None
        elapsed = time.perf_counter() - started
        if (
            resp is not None
        ):  # the client's own pauses (rate limit, back-off, a new login) are not the target's
            elapsed = float(resp.extensions.get(ANSWERED_IN, elapsed))
        return resp, record(label, self.session.identity.name, exchange, resp), elapsed
