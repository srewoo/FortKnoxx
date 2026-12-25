"""Postman Collection v2.0/v2.1 and Newman JSON report import (task 4.9)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from engines.api_testing.ingest.har import IngestFormatError
from engines.api_testing.ingest.model import (
    FILE,
    MULTIPART,
    URLENCODED,
    FormFields,
    ImportedExchange,
    build_exchange,
)
from engines.api_testing.ledger import heuristic_template

_VAR = re.compile(r"\{\{\s*([^{}\s]+)\s*\}\}")
_COLON_PARAM = re.compile(r"^:([A-Za-z_][\w-]*)$")


def _variables(*sources: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for src in sources:
        items = src.get("variable", src.get("values")) if isinstance(src, dict) else None
        for v in items or []:
            if isinstance(v, dict) and v.get("key") and not v.get("disabled") and v.get("enabled") is not False and v.get("value") is not None:
                out[str(v["key"])] = str(v["value"])
    return out


def _subst(text: str, env: dict[str, str]) -> str:
    for _ in range(3):  # variables may reference variables
        new = _VAR.sub(lambda m: env.get(m.group(1), m.group(0)), text)
        if new == text:
            break
        text = new
    return text


def _url_text(url: Any, env: dict[str, str]) -> str:
    if isinstance(url, str):
        return _subst(url, env)
    if not isinstance(url, dict):
        return ""
    if isinstance(url.get("raw"), str):
        return _subst(url["raw"], env)
    host = url.get("host")
    host = ".".join(map(str, host)) if isinstance(host, list) else str(host or "")
    path = url.get("path")
    segs = [s if isinstance(s, str) else str(s.get("value", "")) for s in path] if isinstance(path, list) else []
    return _subst(f"{url.get('protocol') or 'https'}://{host}/" + "/".join(segs), env)


def _templated_path(url_text: str) -> str:
    segs = []
    for seg in urlsplit(url_text).path.split("/"):
        colon = _COLON_PARAM.match(seg)
        braced = _VAR.fullmatch(seg)
        name = colon.group(1) if colon else braced.group(1) if braced else None
        segs.append(f"{{{name}}}" if name else seg)
    return heuristic_template("/".join(segs) or "/")


def _auth_names(auth: Any) -> tuple[str, ...]:
    kind = auth.get("type") if isinstance(auth, dict) else None
    if kind in {"bearer", "basic", "digest", "oauth2", "hawk", "awsv4"}:
        return ("Authorization",)
    if kind == "apikey":
        entries = {i.get("key"): i.get("value") for i in auth.get("apikey", []) if isinstance(i, dict)}
        return (str(entries.get("key") or "X-API-Key"),) if entries.get("in", "header") == "header" else ()
    return ()


def _form(entries: Any, env: dict[str, str]) -> FormFields:
    return [(str(i["key"]), FILE if i.get("type") == "file" else _subst(str(i.get("value", "")), env))
            for i in entries or [] if isinstance(i, dict) and i.get("key") and not i.get("disabled")]


def _body(body: Any, env: dict[str, str]) -> tuple[str | FormFields | None, str | None]:
    """The body of a Postman request and, when its mode says so, its content type."""
    if not isinstance(body, dict):
        return None, None
    mode = body.get("mode")
    if mode == "raw" and isinstance(body.get("raw"), str):
        return body["raw"], "application/json" if body["raw"].lstrip().startswith(("{", "[")) else None
    if mode == "urlencoded":
        return _form(body.get("urlencoded"), env), URLENCODED
    if mode == "formdata":
        return _form(body.get("formdata"), env), MULTIPART
    return None, None


def _exchange(request: Any, response: Any, env: dict[str, str], allowed: set[str],
              inherited_auth: tuple[str, ...]) -> ImportedExchange | None:
    if isinstance(request, str):
        request = {"method": "GET", "url": request}
    if not isinstance(request, dict):
        return None
    url_text = _url_text(request.get("url"), env)
    headers = [(str(h["key"]), _subst(str(h.get("value", "")), env)) for h in request.get("header") or []
               if isinstance(h, dict) and h.get("key") and not h.get("disabled")]
    response = response if isinstance(response, dict) else {}
    ctype = next((str(h.get("value")) for h in response.get("header") or []
                  if isinstance(h, dict) and str(h.get("key", "")).lower() == "content-type"), None)
    code = response.get("code")
    body, mode_type = _body(request.get("body"), env)
    declared = next((v for k, v in headers if k.lower() == "content-type"), None)
    ex = build_exchange(str(request.get("method") or "GET"), url_text, headers, body,
                        code if isinstance(code, int) else None, ctype,
                        extra_auth=_auth_names(request.get("auth")) or inherited_auth,
                        template=_templated_path(url_text),
                        request_content_type=declared or mode_type)
    return ex if ex is not None and ex.host in allowed else None


def _walk(items: list[Any], env: dict[str, str], allowed: set[str], auth: tuple[str, ...],
          out: list[ImportedExchange]) -> None:
    for item in items:
        if not isinstance(item, dict):
            continue
        scoped = _auth_names(item.get("auth")) or auth
        if isinstance(item.get("item"), list):
            _walk(item["item"], env, allowed, scoped, out)
        elif "request" in item:
            responses = item.get("response")
            ex = _exchange(item["request"], responses[0] if isinstance(responses, list) and responses else None,
                           env, allowed, scoped)
            if ex is not None:
                out.append(ex)


def parse_postman(doc: Any, allowed_hosts: set[str],
                  environment: Any = None) -> tuple[list[ImportedExchange], str]:
    """Returns (exchanges, source) where source is ``postman`` or ``newman``."""
    allowed = {h.lower().rstrip(".") for h in allowed_hosts}
    if not isinstance(doc, dict):
        raise IngestFormatError("expected a JSON object")
    out: list[ImportedExchange] = []
    run = doc.get("run")
    if isinstance(run, dict) and isinstance(run.get("executions"), list):
        env = _variables(doc.get("collection"), doc.get("environment"), environment)
        for ex in run["executions"]:
            if isinstance(ex, dict):
                parsed = _exchange(ex.get("request"), ex.get("response"), env, allowed, ())
                if parsed is not None:
                    out.append(parsed)
        return out, "newman"
    if isinstance(doc.get("item"), list) and isinstance(doc.get("info"), dict):
        env = _variables(doc, environment)
        _walk(doc["item"], env, allowed, _auth_names(doc.get("auth")), out)
        return out, "postman"
    raise IngestFormatError("not a Postman collection (item/info) or Newman report (run.executions)")
