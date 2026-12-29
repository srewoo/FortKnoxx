"""Stand-in applications for the injection proofs: for each flaw a route that has it and twins that do not.

Nothing here runs a command, a query or a fetch. Each vulnerable route acts out
what the real flaw would do: it waits, returns other rows, or tells the test's
listener that its address was fetched.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import zlib
from urllib.parse import parse_qs

import httpx

from engines.api_testing.injection_candidates import candidates_for
from engines.api_testing.injection_runner import InjectionConfig, run_injection_tests
from engines.api_testing.oob import Interaction, OOBPayload
from engines.api_testing.oob_oracle import OOBSession

BASE = "https://app.example.com"
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
ROWS = ["anna", "ben", "cara"]
_URL = re.compile(r"https?://[^\s\"'<>`)]+")
_SLEEP = re.compile(r"(?:;|\||&|`|\$\()\s*sleep (\d+(?:\.\d+)?)")
_SHELL_FETCH = re.compile(r"(?:;|\||`|\$\()\s*(?:curl -s|wget -q -O /dev/null) (https?://[^\s`)]+)")
_SQL_SLEEP = re.compile(r"(?:SLEEP|pg_sleep)\((\d+(?:\.\d+)?)\)|WAITFOR DELAY '0:0:(\d+(?:\.\d+)?)'")
_SUM = re.compile(r"\{\{(\d+)([*+])(\d+)\}\}")
_ENTITY = re.compile(r'<!ENTITY (?:% )?x SYSTEM "([^"]+)">')


class Listener:
    """The scan's callback listener, in memory."""

    def __init__(self, answers_for_everything: bool = False) -> None:
        self.hits: list[Interaction] = []
        self.issued = 0
        self.answers_for_everything = answers_for_everything

    async def new_payload(self) -> OOBPayload:
        self.issued += 1
        return OOBPayload(cid=f"c{self.issued}", url=f"http://oob.test/i/c{self.issued}")

    async def interactions(self, cid: str) -> list[Interaction]:
        if self.answers_for_everything:
            return [Interaction(cid=cid, ts=1.0, method="GET", path="/", remote_addr="10.0.0.9")]
        return [h for h in self.hits if h.cid == cid]

    async def close(self) -> None:
        return None

    def fetch(self, url: str, via: str = "path") -> None:
        cid = url.rstrip("/").rsplit("/", 1)[-1]
        self.hits.append(
            Interaction(cid=cid, ts=1.0, method="GET", path="/", remote_addr="10.0.0.9", via=via)
        )


def _page(text: str, status: int = 200) -> httpx.Response:
    return httpx.Response(status, headers={"content-type": "text/html; charset=utf-8"}, text=text)


def _rows(rows: list[str]) -> httpx.Response:
    return httpx.Response(200, json={"rows": rows})


async def _sql(value: str) -> httpx.Response:
    """``SELECT name FROM people WHERE name = '<value>'`` as a database with single quotes would read it."""
    if (wait := _SQL_SLEEP.search(value)) and "'" in value:
        await asyncio.sleep(float(wait.group(1) or wait.group(2)))
        return _rows([])
    if re.search(r"' OR (?:'1'='1|1=1)", value):
        return _rows(ROWS)
    if re.search(r"' AND (?:'1'='2|1=2)", value):
        return _rows([])
    if value.count("'") % 2:
        return httpx.Response(500, text='SQLITE_ERROR: near "\'": syntax error')
    return _rows([r for r in ROWS if r == value])


def app(listener: Listener, seen: list[httpx.Request] | None = None):
    async def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        path = request.url.path
        value = next(iter(parse_qs(request.url.query.decode(), keep_blank_values=True).values()), [""])[0]
        if path == "/sqli/vuln":
            return await _sql(value)
        if path == "/sqli/safe":
            return _rows([r for r in ROWS if r == value])
        if path == "/sqli/blind":  # the same answer whatever is sent; only a wait gives it away
            if (wait := _SQL_SLEEP.search(value)) and "'" in value:
                await asyncio.sleep(float(wait.group(1) or wait.group(2)))
            return _rows(ROWS)
        if path == "/sqli/errors":
            broken = value.count("'") % 2
            return httpx.Response(500, text="SQLSTATE[42000]: syntax error") if broken else _rows(ROWS)
        if path == "/sqli/generic_error":
            return httpx.Response(500, text="Internal error") if value.count("'") % 2 else _rows(ROWS)
        if path == "/sqli/suggests":  # any quote gets a longer "did you mean" page; no query is changed
            return _rows(ROWS if "'" in value or '"' in value else [])
        if path == "/sqli/varies":  # the answer's size follows the input, as a search result does
            return _rows(["x" * (zlib.crc32(value.encode()) % 300)])
        if (
            path == "/sqli/union"
        ):  # name,price FROM items WHERE name LIKE '%<value>%' -- two columns, ') wrapping
            o = re.search(r"'\)\s+ORDER BY\s+(\d+)\s*--", value, re.IGNORECASE)
            if o:  # ORDER BY is valid up to the column count (2) and an error past it
                return (
                    _rows(ROWS)
                    if 1 <= int(o.group(1)) <= 2
                    else httpx.Response(
                        500, text="1st ORDER BY term out of range - should be between 1 and 2"
                    )
                )
            m = re.search(r"'\)\s+UNION SELECT\s+(.+?)\s*--", value, re.IGNORECASE)
            if m:
                cols = [c.strip().strip("'") for c in m.group(1).split(",")]
                if len(cols) != 2:
                    return httpx.Response(
                        500,
                        text="SELECTs to the left and right of UNION do not have the same number of result columns",
                    )
                return _rows([cols[0]])  # the first selected literal is carried back
            return httpx.Response(500, text="syntax error") if value.count("'") % 2 else _rows([])
        if path == "/sqli/union_echo":  # injectable but it also echoes the raw search term
            m = re.search(r"'\)\s+UNION SELECT\s+'([^']+)'", value, re.IGNORECASE)
            return _page(f"<p>no results for {value}</p>" if not m else f"<p>{m.group(1)}</p>")
        if path.startswith("/people/"):
            return await _sql(path.removeprefix("/people/"))
        if path == "/sqli/login":
            who = json.loads(request.content or b"{}").get("user", "")
            ok = bool(re.search(r"' OR (?:'1'='1|1=1)", who))
            return httpx.Response(200 if ok else 401, json={"token": "t"} if ok else {"error": "bad login"})
        if path.startswith("/cmd/"):
            return await _cmd(path, value, listener)
        if path.startswith("/ssrf/"):
            if value.startswith("http") and path != "/ssrf/safe":
                listener.fetch(value, via="dns" if path == "/ssrf/lookup" else "path")
            return httpx.Response(200, json={"ok": True})
        if path.startswith("/xxe/"):
            return _xxe(path, request, listener)
        if path.startswith("/ssti/"):
            return _ssti(path, value)
        if path.startswith("/files/"):
            return _files(path, value)
        if path.startswith("/go/"):
            return _go(path, value)
        if path.startswith("/xss/"):
            return _xss(path, value)
        return httpx.Response(404)

    return handler


async def _cmd(path: str, value: str, listener: Listener) -> httpx.Response:
    if path == "/cmd/vuln" and (wait := _SLEEP.search(value)):
        await asyncio.sleep(float(wait.group(1)))
    if path in ("/cmd/vuln", "/cmd/blind") and (fetched := _SHELL_FETCH.search(value)):
        listener.fetch(fetched.group(1))
    if path == "/cmd/slow" and re.search(r"[^\w.-]", value):  # slow for any odd character, wait or not
        await asyncio.sleep(0.35)
    elif path == "/cmd/preview" and (shown := _URL.search(value)):  # fetches any address it is shown
        listener.fetch(shown.group(0))
    return httpx.Response(200, json={"pinged": True})


def _xxe(path: str, request: httpx.Request, listener: Listener) -> httpx.Response:
    body = request.content.decode()
    if path == "/xxe/json" or "xml" not in request.headers.get("content-type", ""):
        return httpx.Response(415, json={"error": "send JSON"})
    if path == "/xxe/vuln" and (entity := _ENTITY.search(body)):
        listener.fetch(entity.group(1))
    if path == "/xxe/fetches_text" and (
        shown := _URL.search(re.sub(r"<!DOCTYPE.*?\]>", "", body, flags=re.S))
    ):
        listener.fetch(shown.group(0))
    return httpx.Response(200, json={"imported": 1})


def _ssti(path: str, value: str) -> httpx.Response:
    if path == "/ssti/vuln":

        def work_out(m: re.Match[str]) -> str:
            a, b = int(m.group(1)), int(m.group(3))
            return str(a * b if m.group(2) == "*" else a + b)

        return _page(f"<p>Hello {_SUM.sub(work_out, value)}</p>")
    if path == "/ssti/calculator":  # shows what was typed and, beside it, a sum it works out by design

        def beside(m: re.Match[str]) -> str:
            return f"{m.group(0)} = {int(m.group(1)) * int(m.group(3)) if m.group(2) == '*' else 0}"

        return _page(f"<p>{_SUM.sub(beside, value)}</p>")
    if path == "/ssti/echo":
        return _page(f"<p>Hello {value}</p>")
    return _page(f"<p>Hello {html.escape(value)}</p>")


def _files(path: str, value: str) -> httpx.Response:
    climbed = value.replace("....//", "../")
    if path == "/files/vuln" and climbed.replace("../", "").lstrip("/") == "etc/passwd":
        return httpx.Response(200, text=PASSWD)
    if path == "/files/mentions_root":  # an error page with the word, not the file
        return httpx.Response(404, text=f"root folder has no file {html.escape(value)}")
    if value == "readme.txt":
        return httpx.Response(200, text="read me")
    return httpx.Response(404, text="no such file")


def _go(path: str, value: str) -> httpx.Response:
    if path == "/go/always":
        return httpx.Response(302, headers={"location": "https://fortknoxx-oast.invalid/"})
    local = value.startswith("/") and not value.startswith(("//", "/\\"))
    if path == "/go/vuln" or local:
        return httpx.Response(302, headers={"location": value})
    return httpx.Response(302, headers={"location": "/"})


def _xss(path: str, value: str) -> httpx.Response:
    if path == "/xss/vuln":
        return _page(f"<p>You searched for {value}</p>")
    if path == "/xss/attr":
        return _page(f'<input name="q" value="{value}">')
    if path == "/xss/attr_quoted":  # quotes are escaped, so the value cannot leave the attribute
        return _page(f'<input name="q" value="{value.replace(chr(34), "&quot;")}">')
    if path == "/xss/json":
        return httpx.Response(200, json={"q": value})
    if path == "/xss/script_text":  # inside a script as data, with the tag-closing characters escaped
        return _page(f"<script>var q = {json.dumps(value).replace('<', chr(92) + 'u003c')};</script>")
    return _page(f"<p>You searched for {html.escape(value)}</p>")


async def prove(cls, address=None, *, listener=None, seeds=(), templates=(), budget=600, seen=None, auth=None,
                classes=None):  # fmt: skip
    """Run the proofs of ``cls`` against one input of the stand-in application."""
    listener = listener or Listener()
    async with httpx.AsyncClient(transport=httpx.MockTransport(app(listener, seen))) as client:
        cands = candidates_for(BASE, urls=[address] if address else [], seeds=seeds, templates=templates,
                               bodies=True)  # fmt: skip
        cfg = InjectionConfig(
            BASE, classes or [cls], auth, budget=budget, delay_s=0.3, wait_s=0.1, quiet_s=0.02
        )
        return await run_injection_tests(cfg, client, cands, OOBSession("s", provider=listener))


def outcomes(result) -> dict[str, str]:
    return {f["test_id"]: f["proof_outcome"] for f in result["findings"]}
