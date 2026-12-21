"""Handler location for annotation/decorator and registration-line frameworks:
Spring, NestJS, Go (Gin/Echo/chi) and Rails."""

from __future__ import annotations

import re

from ..routes.files import RepoFiles
from ..routes.textscan import mask_comments, scan_call_args
from .model import CodeSpan, Handler

_MAX_BODY = 8000
_CLASS = re.compile(r"^\s*(?:export\s+)?(?:public\s+|abstract\s+|final\s+)*(?:class|interface)\s+\w+")
_ANNOT = re.compile(r"^\s*@\w")
_STRINGS = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")


def _lines(repo: RepoFiles, rel: str) -> tuple[list[str], list[str]]:
    raw = repo.read(rel)
    return mask_comments(raw).split("\n"), raw.split("\n")


def _span(rel: str, masked: list[str], raw: list[str], first: int, last: int) -> CodeSpan:
    """Inclusive 1-based line range."""
    return CodeSpan(rel, first, "\n".join(masked[first - 1 : last]), "\n".join(raw[first - 1 : last]))


def _brace_close(masked: list[str], first: int) -> int:
    """1-based line of the ``}`` closing the first ``{`` at or after ``first``."""
    depth, seen = 0, False
    for idx in range(first - 1, min(len(masked), first + 400)):
        for ch in _STRINGS.sub('""', masked[idx]):
            if ch == "{":
                depth, seen = depth + 1, True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            return idx + 1
    return min(len(masked), first + 60)


def _annotations_above(masked: list[str], line: int) -> int:
    first = line
    while first > 1 and (_ANNOT.match(masked[first - 2]) or masked[first - 2].strip().startswith((")", "*", "//"))):
        first -= 1
    return first


def _class_header(masked: list[str], line: int) -> tuple[int, int] | None:
    for idx in range(line - 2, -1, -1):
        if _CLASS.match(masked[idx]):
            return _annotations_above(masked, idx + 1), idx + 1
    return None


def locate_annotated(repo: RepoFiles, rel: str, line: int) -> Handler | None:
    """Spring / Nest: annotations above the mapping line, class annotations, method body."""
    masked, raw = _lines(repo, rel)
    if not 1 <= line <= len(masked):
        return None
    spans = []
    head = _class_header(masked, line)
    if head:
        spans.append(_span(rel, masked, raw, head[0], head[1]))
    first = _annotations_above(masked, line)
    spans.append(_span(rel, masked, raw, first, _brace_close(masked, line)))
    return Handler(rel, line, tuple(spans))


_GO_CALL = re.compile(r"\.(GET|POST|PUT|DELETE|PATCH|Any|Handle)\(")


def _go_handler_name(masked: list[str], line: int) -> str | None:
    text = "\n".join(masked[line - 1 : line + 6])
    m = _GO_CALL.search(text)
    scanned = scan_call_args(text, m.end() - 1) if m else None
    if not scanned or len(scanned[0]) < 2:
        return None
    args = scanned[0][1:]
    echo = "labstack/echo" in "\n".join(masked)
    pick = args[0] if echo else args[-1]
    return None if pick.lstrip().startswith("func") else re.sub(r"\(.*$", "", pick).strip().split(".")[-1]


def locate_go(repo: RepoFiles, rel: str, line: int) -> Handler | None:
    masked, raw = _lines(repo, rel)
    if not 1 <= line <= len(masked):
        return None
    if re.search(r"func\s*\(", masked[line - 1]):
        return Handler(rel, line, (_span(rel, masked, raw, line, _brace_close(masked, line)),))
    name = _go_handler_name(masked, line)
    if not name:
        return None
    pat = re.compile(rf"^\s*func\s*(?:\([^)]*\)\s*)?{re.escape(name)}\s*\(")
    for f in [rel, *[g for g in repo.list((".go",)) if g != rel]]:
        fm, fr = _lines(repo, f)
        for idx, ln in enumerate(fm):
            if pat.match(ln):
                return Handler(rel, line, (_span(f, fm, fr, idx + 1, _brace_close(fm, idx + 1)),))
    return None


_TO = re.compile(r"""(?:to:\s*|=>\s*|,\s*)['"](\w+(?:/\w+)*)#(\w+)['"]""")
_RESOURCES = re.compile(r"^\s*(?:resources?|namespace|scope)\s+:(\w+)")


def _action_for(method: str, template: str) -> str:
    detail = template.rstrip("/").endswith("}")
    table = {"GET": "show" if detail else "index", "POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "destroy"}
    return table.get(method, "index")


def _ruby_def(masked: list[str], name: str) -> tuple[int, int] | None:
    pat = re.compile(rf"^(\s*)def\s+{re.escape(name)}\b")
    for idx, ln in enumerate(masked):
        m = pat.match(ln)
        if not m:
            continue
        indent = len(m.group(1))
        for j in range(idx + 1, len(masked)):
            if re.match(rf"^\s{{{indent}}}end\b", masked[j]) and not masked[j].startswith(" " * (indent + 1)):
                return idx + 1, j + 1
        return idx + 1, min(len(masked), idx + 40)
    return None


def _rails_controller(repo: RepoFiles, name: str) -> str | None:
    stem = name.split("/")[-1] + "_controller.rb"
    return next((f for f in repo.list((".rb",)) if f.endswith("app/controllers/" + name + "_controller.rb")
                 or f.endswith("/" + stem)), None)


def locate_rails(repo: RepoFiles, rel: str, line: int, method: str, template: str) -> Handler | None:
    masked, _ = _lines(repo, rel)
    text = masked[line - 1] if 1 <= line <= len(masked) else ""
    to = _TO.search(text)
    if to:
        controller, action = to.group(1), to.group(2)
    else:
        segs = [s for s in template.split("/") if s and not s.startswith("{")]
        if not segs:
            return None
        controller, action = segs[0], _action_for(method, template)
    ctrl_file = _rails_controller(repo, controller)
    if ctrl_file is None:
        return None
    cm, cr = _lines(repo, ctrl_file)
    body = _ruby_def(cm, action)
    if body is None:
        return None
    header = [i + 1 for i, ln in enumerate(cm) if re.match(r"^\s*(before_action|skip_before_action|load_and_authorize|authorize_resource)", ln)
              and _applies(ln, action)]
    spans = [_span(ctrl_file, cm, cr, n, n) for n in header]
    spans.append(_span(ctrl_file, cm, cr, body[0], body[1]))
    return Handler(rel, line, tuple(spans))


def _applies(decl: str, action: str) -> bool:
    only = re.search(r"only:\s*(?:\[([^\]]*)\]|:(\w+))", decl)
    except_ = re.search(r"except:\s*(?:\[([^\]]*)\]|:(\w+))", decl)
    if only:
        return action in re.findall(r"\w+", only.group(1) or only.group(2) or "")
    if except_:
        return action not in re.findall(r"\w+", except_.group(1) or except_.group(2) or "")
    return True
