"""Reflected cross-site scripting, judged from the page's text: no browser is run.

A tag carrying a random marker is sent. It counts only where it comes back
unescaped in an HTML page at a place where a browser would read it as a tag:
not inside a quoted attribute, a script, a text area, a title, a style block or
a comment, unless the text sent before it closes that place. Capped at "likely",
because no browser ran it.
"""

from __future__ import annotations

import re
import secrets

import httpx

from engines.api_testing.checks.injection_blind import NO_ANSWER, Env
from engines.api_testing.injection_common import Candidate, allow, fill
from engines.api_testing.proof import ProofTest, Run, Verdict

CLS = "xss"
CWE = "CWE-79"
TAG = "<svg onload={m}>"
SHAPES = allow(CLS, TAG, '"><svg onload={m}>', "'><svg onload={m}>", "</script><svg onload={m}>",
               "</textarea><svg onload={m}>", "</title><svg onload={m}>", "--><svg onload={m}>")  # fmt: skip
PLAIN = allow(CLS, "{m}")[0]
_TEXT_ONLY = ("script", "style", "textarea", "title", "noscript", "xmp", "iframe")
_OPEN = re.compile(r"<(script|style|textarea|title|noscript|xmp|iframe)\b[^>]*>", re.IGNORECASE)


def _place(before: str) -> str:
    """Where a browser's parser is after reading ``before``: ``data`` means the next ``<`` starts a tag."""
    i, n = 0, len(before)
    while i < n:
        if before.startswith("<!--", i):
            end = before.find("-->", i + 4)
            if end < 0:
                return "comment"
            i = end + 3
        elif (opened := _OPEN.match(before, i)) is not None:
            name = opened.group(1).lower()
            closed = re.compile(rf"</{name}\s*>", re.IGNORECASE).search(before, opened.end())
            if closed is None:
                return name
            i = closed.end()
        elif before[i] == "<" and i + 1 < n and (before[i + 1].isalpha() or before[i + 1] == "/"):
            i = _tag_end(before, i + 1)
            if i < 0:
                return "tag"
        else:
            i += 1
    return "data"


def _tag_end(text: str, i: int) -> int:
    """Index after the ``>`` that ends the tag starting before ``i``; -1 when the text ends inside it."""
    quote = ""
    while i < len(text):
        char = text[i]
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == ">":
            return i + 1
        i += 1
    return -1


def runs_as_markup(resp: httpx.Response | None, tag: str) -> Verdict:
    if resp is None or "html" not in resp.headers.get("content-type", "").lower():
        return Verdict(False, "marker", "not an HTML page")
    text, at = resp.text, -1
    while (at := text.find(tag, at + 1)) >= 0:
        if _place(text[:at]) == "data":
            return Verdict(True, "marker", "the tag came back unescaped where a browser reads it as a tag")
    return Verdict(False, "marker", "escaped, absent, or in a place where it is only text")


def applies(cand: Candidate) -> bool:
    return cand.method == "GET"


def build(cand: Candidate, env: Env) -> list[ProofTest]:
    marker = f"fkx{secrets.token_hex(4)}"
    tag = TAG.replace("{m}", marker)

    async def ask(label: str, value: str) -> Run:
        resp, step, _ = await env.inj.send(label, cand.request(value))
        if resp is None:
            return Run([step], ok=False, why=NO_ANSWER)
        return Run([step], verdict=runs_as_markup(resp, tag))

    async def baseline() -> Run:
        return await ask("baseline", cand.honest)

    async def control() -> Run:
        return await ask("control", fill(CLS, PLAIN, m=marker))

    async def attack() -> Run:
        steps = []
        for shape in SHAPES:
            run = await ask("attack", fill(CLS, shape, m=marker))
            steps += run.steps
            if run.verdict and run.verdict.passed:
                return Run(steps, verdict=run.verdict)
        return Run(steps, verdict=Verdict(False, "marker", "the tag never came back as a tag"))

    return [ProofTest(
        test_id="FK-INJ070", title=f"Reflected cross-site scripting in '{cand.name}'", cwe=CWE, severity="medium",
        target=cand.template, method=cand.method, baseline=baseline, control=control, attack=attack,
        max_outcome="likely", keeps_severity=True,
        cap_reason="the page was read as text; no browser ran it.",
        description=(f"A tag sent in '{cand.name}' comes back unescaped in the page, at a place where a browser "
                     "reads it as a tag and runs its script."),
    )]  # fmt: skip
