"""Find an Express/Fastify/Koa handler's source from its registration line."""

from __future__ import annotations

import posixpath
import re

from ..routes.files import RepoFiles
from ..routes.paths import normalise_template
from ..routes.textscan import LineIndex, mask_comments, scan_call_args, skip_string, string_value
from .model import CodeSpan, Handler

JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_MAX_BODY = 8000
_IMPORT_SPEC = re.compile(r"""(?:from\s+|require\(\s*)['"](\.{1,2}/[^'"]+)['"]""")
_NAME = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:\(\s*[^)]*\)\s*)?$")
_TRY = ("", ".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.js")


def masked(repo: RepoFiles, rel: str) -> str:
    return mask_comments(repo.read(rel))


def _span(repo: RepoFiles, rel: str, text: str, start: int, end: int) -> CodeSpan:
    li = LineIndex(text)
    raw = repo.read(rel)
    return CodeSpan(rel, li.line(start), text[start:end], raw[start:end])


def _brace_end(text: str, open_idx: int) -> int:
    depth = 0
    i = open_idx
    limit = min(len(text), open_idx + _MAX_BODY)
    while i < limit:
        c = text[i]
        if c in "\"'`":
            i = skip_string(text, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return limit


def _line_offset(text: str, line: int) -> int:
    off = 0
    for _ in range(line - 1):
        nxt = text.find("\n", off)
        if nxt < 0:
            return len(text)
        off = nxt + 1
    return off


def _registration(text: str, line: int) -> tuple[list[str], int, int] | None:
    """Top-level args of the call that starts on ``line`` (plus its offsets)."""
    start = _line_offset(text, line)
    m = re.compile(r"\w[\w$.]*\s*(?:\.\s*\w+\s*)*\(").search(text, start, text.find("\n", start) + 1 or len(text))
    if not m:
        return None
    open_idx = m.end() - 1
    scanned = scan_call_args(text, open_idx)
    if not scanned:
        return None
    return scanned[0], start, scanned[1] + 1


def _resolve(repo: RepoFiles, from_rel: str, spec: str) -> str | None:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(from_rel), spec))
    for suffix in _TRY:
        cand = base + suffix
        if repo.has(cand) and cand.endswith(JS_SUFFIXES):
            return cand
    return None


def _definitions(name: str) -> re.Pattern[str]:
    n = re.escape(name)
    return re.compile(
        rf"(?:function\s*\*?\s+{n}\b|(?:const|let|var)\s+{n}\s*=|this\.{n}\s*=|(?:module\.)?exports\.{n}\s*=|"
        rf"^\s*(?:async\s+)?{n}\s*\([^)]*\)\s*\{{|\b{n}\s*:\s*(?:async\s*)?(?:function|\())",
        re.M,
    )


def _find_definition(repo: RepoFiles, route_file: str, name: str) -> CodeSpan | None:
    pattern = _definitions(name)
    imported = [r for s in _IMPORT_SPEC.findall(repo.read(route_file)) if (r := _resolve(repo, route_file, s))]
    ordered = [route_file, *imported]
    ordered += [f for f in repo.list(JS_SUFFIXES) if f not in ordered and name in repo.read(f)]
    for rel in ordered:
        text = masked(repo, rel)
        m = pattern.search(text)
        if not m:
            continue
        brace = text.find("{", m.end() - 1 if text[m.end() - 1] == "{" else m.end())
        if brace < 0:
            continue
        return _span(repo, rel, text, m.start(), _brace_end(text, brace))
    return None


def _handler_name(arg: str) -> str | None:
    arg = arg.strip()
    if arg.startswith(("(", "async", "function")) or "=>" in arg.split("\n")[0]:
        return None
    m = _NAME.search(re.sub(r"\)\s*$", ")", arg))
    if not m:
        m = re.search(r"([A-Za-z_$][\w$]*)\s*$", arg)
    return m.group(1) if m else None


def locate_js(repo: RepoFiles, rel: str, line: int) -> Handler | None:
    text = masked(repo, rel)
    reg = _registration(text, line)
    if reg is None:
        return None
    args, start, end = reg
    spans = [_span(repo, rel, text, start, end)]
    trailing = args[-1] if len(args) > 1 else args[0] if args else ""
    inline = _handler_name(trailing) is None
    if not inline:
        found = _find_definition(repo, rel, _handler_name(trailing) or "")
        if found is None:
            return None
        spans.append(found)
    return Handler(rel, line, tuple(spans))


def _covers(prefix: str, template: str) -> bool:
    segs_p = [x for x in normalise_template(prefix).split("/") if x]
    segs_t = [x for x in template.split("/") if x]
    return len(segs_p) <= len(segs_t) and all(
        a == b or (a.startswith("{") and b.startswith("{")) for a, b in zip(segs_p, segs_t, strict=False)
    )


def use_spans(repo: RepoFiles, rel: str, line: int, template: str) -> list[CodeSpan]:
    """``app.use('/prefix', guard())`` calls before ``line`` whose prefix covers ``template``."""
    text = masked(repo, rel)
    index = LineIndex(text)
    out: list[CodeSpan] = []
    for m in re.finditer(r"\.\s*use\s*\(", text):
        if index.line(m.start()) >= line:
            break
        scanned = scan_call_args(text, m.end() - 1)
        if not scanned or len(scanned[0]) < 2:
            continue
        prefix = string_value(scanned[0][0])
        if prefix is not None and _covers(prefix, template):
            out.append(_span(repo, rel, text, m.start(), scanned[1] + 1))
    return out
