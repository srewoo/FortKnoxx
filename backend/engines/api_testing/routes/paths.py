"""Path joining and parameter normalisation shared by every extractor."""

from __future__ import annotations

import re

_ANGLE = re.compile(r"<(?:[\w.]+:)?(\w+)>")  # Flask / Django: <int:uid>
_BRACE = re.compile(r"\{(\w+)(?::[^{}]*)?\}")  # FastAPI / Spring: {id:\d+}, {p:path}
_COLON = re.compile(r"(?<![\w{}:])[:](\w+)(?:\([^)]*\))?\??")  # Express / Gin / Rails: :id
_STAR = re.compile(r"\*(\w+)")  # Gin / Echo catch-all: *filepath
_PARAM = re.compile(r"\{[^{}]*\}")


def join_paths(*parts: str) -> str:
    """Join URL fragments into one path with a single leading slash."""
    kept = [p.strip() for p in parts if p and p.strip().strip("/")]
    if not kept:
        return "/"
    joined = "/" + "/".join(p.strip("/") for p in kept)
    return joined + "/" if kept[-1].endswith("/") else joined


def normalise_template(path: str) -> str:
    """Rewrite any framework parameter spelling to ``{name}``."""
    out = _ANGLE.sub(r"{\1}", path)
    out = _BRACE.sub(r"{\1}", out)
    out = _COLON.sub(r"{\1}", out)
    out = _STAR.sub(r"{\1}", out)
    return re.sub(r"/{2,}", "/", out)


def probe_template(template: str) -> str:
    """Replace every ``{x}`` with ``{id}`` (what the existing probes substitute)."""
    return _PARAM.sub("{id}", template)


def normalise_file(path: str) -> str:
    """Normalise a repo-relative path for comparison."""
    out = path.replace("\\", "/")
    while out.startswith("./"):
        out = out[2:]
    return out.lstrip("/")
